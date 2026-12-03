import hmac
import ipaddress
import json
import os
from pathlib import Path

from ryu.app.wsgi import ControllerBase, WSGIApplication, route
from ryu.base import app_manager
from ryu.controller import dpset
from ryu.controller.handler import set_ev_cls
from ryu.ofproto import ofproto_v1_3
from webob import Response


MITIGATION_COOKIE = 0x4359444546450001


def load_engine_key():
    key = os.environ.get("IPS_API_KEY", "").strip()
    key_file = os.environ.get("IPS_API_KEY_FILE")
    if not key and key_file:
        key = Path(key_file).read_text(encoding="utf-8").strip()
    if not key and os.environ.get("IPS_DEPLOYMENT") == "container":
        raise RuntimeError("Configura IPS_API_KEY o IPS_API_KEY_FILE para iniciar Ryu")
    return key.encode("utf-8")


class IPSController(ControllerBase):
    def __init__(self, req, link, data, **config):
        super(IPSController, self).__init__(req, link, data, **config)
        self.my_app_ins = data['my_app']

    @route('health', '/health', methods=['GET'])
    def health(self, req, **kwargs):
        return Response(json_body={"status": "ok"})

    @route('ips', '/ips/block', methods=['POST'])
    def block_ip(self, req, **kwargs):
        key = self.my_app_ins.engine_key
        provided = req.headers.get("X-API-Key", "").encode("utf-8")
        if key and not hmac.compare_digest(key, provided):
            return Response(status=401, json_body={"error": "Clave de motor inválida"})

        try:
            body = json.loads(req.body)
            ip = body.get("ip") if isinstance(body, dict) else None
            if not isinstance(ip, str):
                raise ValueError
            source = str(ipaddress.IPv4Address(ip))
        except ValueError:
            return Response(status=400, json_body={"error": "Se requiere una dirección IPv4 válida"})

        print(f"🛑 [API] Orden de bloqueo recibida para IP: {source}")
        if not self.my_app_ins.agregar_regla_bloqueo_global(source):
            return Response(status=503, json_body={"error": "No hay switches registrados"})
        return Response(json_body={"status": "requested", "ip": source})


class IPSSDNController(app_manager.RyuApp):
    """Controlador IPS; OVS_NORMAL aplica el aprendizaje y las VLAN de acceso."""
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]
    _CONTEXTS = {
        'wsgi': WSGIApplication,
        'dpset': dpset.DPSet
    }

    def __init__(self, *args, **kwargs):
        super(IPSSDNController, self).__init__(*args, **kwargs)
        self.engine_key = load_engine_key()
        self.wsgi = kwargs['wsgi']
        self.dpset = kwargs['dpset']
        self.wsgi.register(IPSController, {'my_app': self})

    @set_ev_cls(dpset.EventDP, dpset.DPSET_EV_DISPATCHER)
    def _event_dp_handler(self, ev):
        dp = ev.dp
        if ev.enter:
            print(f"✅ [SDN] Switch OVS conectado y registrado (DPID: {dp.id})")
            self.install_table_miss(dp)
        else:
            print(f"❌ [SDN] Switch OVS desconectado (DPID: {dp.id})")

    def install_table_miss(self, datapath):
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        match = parser.OFPMatch()
        # El pipeline NORMAL de OVS respeta los tags de acceso y aprende por
        # VLAN. El aprendizaje manual/FLOOD del controlador podría mezclar L2.
        actions = [parser.OFPActionOutput(ofproto.OFPP_NORMAL)]
        self.add_flow(datapath, 0, match, actions)

    def add_flow(self, datapath, priority, match, actions, buffer_id=None, *, cookie=0):
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        inst = [parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS, actions)]
        if buffer_id is not None:
            mod = parser.OFPFlowMod(datapath=datapath, buffer_id=buffer_id,
                                    cookie=cookie, priority=priority, match=match,
                                    instructions=inst)
        else:
            mod = parser.OFPFlowMod(datapath=datapath, cookie=cookie, priority=priority,
                                    match=match, instructions=inst)
        datapath.send_msg(mod)

    def agregar_regla_bloqueo_global(self, ip_atacante):
        switches = self.dpset.get_all()
        if not switches:
            print("⚠️ [ERROR] No hay switches registrados. La regla no pudo instalarse.")
            return False
        
        for dpid, datapath in switches:
            parser = datapath.ofproto_parser
            match = parser.OFPMatch(eth_type=0x0800, ipv4_src=ip_atacante)
            actions = [] 
            self.add_flow(datapath, 100, match, actions, cookie=MITIGATION_COOKIE)
            print(f"🛑 [IPS] Regla DROP enviada para IP {ip_atacante} en DPID {dpid}")
        return True

