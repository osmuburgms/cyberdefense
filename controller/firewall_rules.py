"""Reglas del firewall del administrador en el switch SDN.

Aplicación Ryu independiente de la mitigación del IPS: usa su propia cookie y
prioridades menores, así que un bloqueo por ataque siempre prevalece sobre una
regla del administrador.

    100  bloqueo del IPS      (ryu_ips_controller.py)
     60  lista blanca         (allow)
     50  lista negra          (block)
      0  tráfico normal
"""

import hmac
import ipaddress
import json

from ryu.app.wsgi import ControllerBase, WSGIApplication, route
from ryu.base import app_manager
from ryu.controller import dpset, ofp_event
from ryu.controller.handler import DEAD_DISPATCHER, MAIN_DISPATCHER, set_ev_cls
from ryu.lib import hub
from ryu.ofproto import ofproto_v1_3
from webob import Response

from ryu_ips_controller import load_engine_key


FIREWALL_COOKIE = 0x4359444546570001
COOKIE_MASK = 0xFFFFFFFFFFFFFFFF
FIREWALL_TABLE = 0
PRIORITIES = {"allow": 60, "block": 50}
PROTOCOLS = {"any": None, "icmp": 1, "tcp": 6, "udp": 17, "gre": 47, "esp": 50}
# Solo transportan túneles VPN: pueden bloquearse en toda la red.
TUNNEL_PROTOCOLS = {"gre", "esp"}
MAX_FLOWS = 4000
SWITCH_TIMEOUT_SECONDS = 5


def _network(value):
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError("Las direcciones deben ser texto")
    network = ipaddress.IPv4Network(value)
    if network.prefixlen == 0:
        return None
    if network.prefixlen == 32:
        return str(network.network_address)
    return str(network)


def compile_rule(rule):
    """Traduce una regla a claves de flujo (prioridad, campos)."""
    if not isinstance(rule, dict):
        raise ValueError("Cada regla debe ser un objeto")
    action = rule.get("action")
    protocol = rule.get("protocol", "any")
    ports = rule.get("ports") or []
    if action not in PRIORITIES:
        raise ValueError("Acción inválida")
    if protocol not in PROTOCOLS:
        raise ValueError("Protocolo inválido")
    if not isinstance(ports, list) or any(
        type(port) is not int or not 1 <= port <= 65535 for port in ports
    ):
        raise ValueError("Puertos inválidos")
    if ports and protocol not in {"tcp", "udp"}:
        raise ValueError("Los puertos requieren TCP o UDP")
    source, destination = _network(rule.get("source")), _network(rule.get("destination"))
    if action == "block" and not (source or destination or ports or protocol in TUNNEL_PROTOCOLS):
        raise ValueError("Una regla no puede bloquear toda la red")

    flows = set()
    for port in ports or [None]:
        # La respuesta de una conexión permitida también debe superar los
        # bloqueos: el switch no recuerda conexiones.
        directions = [(source, destination, "dst")]
        if action == "allow":
            directions.append((destination, source, "src"))
        for origin, target, side in directions:
            fields = {"eth_type": 0x0800}
            if origin:
                fields["ipv4_src"] = origin
            if target:
                fields["ipv4_dst"] = target
            if PROTOCOLS[protocol] is not None:
                fields["ip_proto"] = PROTOCOLS[protocol]
            if port is not None:
                fields[f"{protocol}_{side}"] = port
            flows.add((PRIORITIES[action], tuple(sorted(fields.items()))))
    return flows


def compile_rules(rules):
    if not isinstance(rules, list):
        raise ValueError("Se esperaba una lista de reglas")
    flows = set()
    for rule in rules:
        flows |= compile_rule(rule)
        if len(flows) > MAX_FLOWS:
            raise ValueError(f"Las reglas superan el máximo de {MAX_FLOWS} flujos")
    return flows


def flow_key(flow):
    """Clave de un flujo leído del switch, comparable con compile_rule()."""
    fields = {}
    for name, value in flow.match.items():
        if isinstance(value, (tuple, list)):
            value = _network("/".join(str(part) for part in value))
        fields[name] = value
    return flow.priority, tuple(sorted(fields.items()))


class SwitchError(Exception):
    pass


class PendingReply:
    def __init__(self):
        self.event = hub.Event()
        self.body = []
        self.error = None


class FirewallAPI(ControllerBase):
    def __init__(self, req, link, data, **config):
        super().__init__(req, link, data, **config)
        self.firewall = data["firewall"]

    def _unauthorized(self, req):
        key = self.firewall.engine_key
        provided = req.headers.get("X-API-Key", "").encode("utf-8")
        if key and not hmac.compare_digest(key, provided):
            return Response(status=401, json_body={"error": "Clave de motor inválida"})
        return None

    @route("firewall", "/firewall/rules", methods=["PUT"])
    def put_rules(self, req, **kwargs):
        error = self._unauthorized(req)
        if error:
            return error
        try:
            body = json.loads(req.body)
            flows = compile_rules(body.get("rules") if isinstance(body, dict) else None)
        except (ValueError, UnicodeDecodeError) as invalid:
            return Response(status=400, json_body={"error": str(invalid)})
        status, result = self.firewall.apply(flows)
        return Response(status=status, json_body=result)


class FirewallController(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]
    _CONTEXTS = {"wsgi": WSGIApplication, "dpset": dpset.DPSet}

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.engine_key = load_engine_key()
        self.dpset = kwargs["dpset"]
        self.pending = {}
        self.lock = hub.Semaphore(1)
        # None hasta que el motor envíe las reglas: un reinicio de Ryu no debe
        # retirar las que el switch ya tiene.
        self.desired = None
        kwargs["wsgi"].register(FirewallAPI, {"firewall": self})

    def apply(self, flows):
        """Deja en cada switch exactamente los flujos indicados."""
        self.desired = flows
        switches = self.dpset.get_all()
        if not switches:
            return 503, {"status": "pending", "error": "No hay switches registrados"}
        result = {"status": "applied", "flows": len(flows), "switches": []}
        for dpid, datapath in switches:
            try:
                self._sync(datapath)
            except SwitchError as error:
                self.logger.warning("Firewall sin confirmar en %016x: %s", dpid, error)
                return 502, {"status": "pending", "error": str(error)}
            result["switches"].append(f"{dpid:016x}")
        return 200, result

    def _sync(self, datapath):
        with self.lock:
            desired = self.desired
            timeout = hub.Timeout(SWITCH_TIMEOUT_SECONDS, SwitchError("El switch no respondió a tiempo"))
            try:
                installed = self._installed(datapath)
                missing, stale = desired - installed, installed - desired
                if not missing and not stale:
                    return
                for key in missing:
                    self._send_flow(datapath, key)
                for key in stale:
                    self._send_flow(datapath, key, delete=True)
                self._request(datapath, datapath.ofproto_parser.OFPBarrierRequest(datapath))
                if self._installed(datapath) != desired:
                    raise SwitchError("El switch no reportó las reglas esperadas")
                self.logger.info(
                    "Firewall sincronizado en %016x: %d nuevas, %d retiradas",
                    datapath.id, len(missing), len(stale),
                )
            finally:
                timeout.cancel()

    def _installed(self, datapath):
        parser = datapath.ofproto_parser
        body = self._request(datapath, parser.OFPFlowStatsRequest(
            datapath,
            table_id=FIREWALL_TABLE,
            cookie=FIREWALL_COOKIE,
            cookie_mask=COOKIE_MASK,
            match=parser.OFPMatch(),
        ))
        return {flow_key(flow) for flow in body if flow.cookie == FIREWALL_COOKIE}

    def _send_flow(self, datapath, key, delete=False):
        ofproto, parser = datapath.ofproto, datapath.ofproto_parser
        priority, fields = key
        options = {}
        if delete:
            options = {
                "command": ofproto.OFPFC_DELETE_STRICT,
                "cookie_mask": COOKIE_MASK,
                "out_port": ofproto.OFPP_ANY,
                "out_group": ofproto.OFPG_ANY,
            }
        elif priority == PRIORITIES["allow"]:
            actions = [parser.OFPActionOutput(ofproto.OFPP_NORMAL)]
            options["instructions"] = [
                parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS, actions)
            ]
        message = parser.OFPFlowMod(
            datapath=datapath,
            cookie=FIREWALL_COOKIE,
            table_id=FIREWALL_TABLE,
            priority=priority,
            match=parser.OFPMatch(**{
                # Ryu espera las redes como (dirección, máscara).
                name: tuple(str(ipaddress.IPv4Network(value).with_netmask).split("/"))
                if isinstance(value, str) and "/" in value else value
                for name, value in fields
            }),
            **options,
        )
        if not datapath.send_msg(message):
            raise SwitchError("El switch se desconectó al enviar las reglas")

    def _request(self, datapath, message):
        datapath.set_xid(message)
        pending = self.pending[(datapath.id, message.xid)] = PendingReply()
        try:
            if not datapath.send_msg(message):
                raise SwitchError("El switch se desconectó")
            pending.event.wait()
            if pending.error:
                raise SwitchError(pending.error)
            return pending.body
        finally:
            self.pending.pop((datapath.id, message.xid), None)

    @set_ev_cls(dpset.EventDP, dpset.DPSET_EV_DISPATCHER)
    def _switch_changed(self, ev):
        if ev.enter and self.desired is not None:
            hub.spawn(self._restore, ev.dp)

    def _restore(self, datapath):
        try:
            self._sync(datapath)
        except SwitchError as error:
            self.logger.warning("Firewall sin restaurar en %016x: %s", datapath.id, error)

    @set_ev_cls(ofp_event.EventOFPFlowStatsReply, MAIN_DISPATCHER)
    def _stats_reply(self, ev):
        pending = self.pending.get((ev.msg.datapath.id, ev.msg.xid))
        if pending:
            pending.body.extend(ev.msg.body)
            if not ev.msg.flags & ev.msg.datapath.ofproto.OFPMPF_REPLY_MORE:
                pending.event.set()

    @set_ev_cls(ofp_event.EventOFPBarrierReply, MAIN_DISPATCHER)
    def _barrier_reply(self, ev):
        pending = self.pending.get((ev.msg.datapath.id, ev.msg.xid))
        if pending:
            pending.event.set()

    @set_ev_cls(ofp_event.EventOFPErrorMsg, MAIN_DISPATCHER)
    def _switch_error(self, ev):
        pending = self.pending.get((ev.msg.datapath.id, ev.msg.xid))
        if pending:
            pending.error = f"El switch rechazó la operación (tipo {ev.msg.type}, código {ev.msg.code})"
            pending.event.set()

    @set_ev_cls(ofp_event.EventOFPStateChange, DEAD_DISPATCHER)
    def _switch_disconnected(self, ev):
        for (dpid, _xid), pending in list(self.pending.items()):
            if dpid == ev.datapath.id:
                pending.error = "El switch se desconectó"
                pending.event.set()
