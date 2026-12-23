import { useCallback, useEffect, useState } from 'react';
import { Alert, Card, Switch } from './ui.jsx';
import { STATES } from './labels.js';

const REFRESH_MS = 4000;
const DETAILS = {
  threats: {
    text: 'Bloquea dominios conocidos por distribuir malware, robar datos o suplantar sitios.',
    hint: 'Si bloquea por error un sitio que necesitas, crea en «Sitios y servicios» una regla Permitir con ese sitio.',
  },
  vpn: {
    text: 'Bloquea los sitios de servicios VPN, proxys, Tor y DNS cifrado, y los puertos y protocolos habituales de OpenVPN, WireGuard, IPsec, L2TP y PPTP.',
    hint: 'No detecta una VPN que se hace pasar por tráfico web normal. Si la empresa usa su propia VPN, permítela con una regla en «IP y puertos».',
  },
};

function listStatus(item) {
  if (!item.list?.domains) {
    return item.list?.error ? `No se pudo descargar la lista: ${item.list.error}. Se reintenta cada 5 minutos.` : 'Descargando la lista…';
  }
  const updated = new Date(item.list.updated_at * 1000).toLocaleString('es', { dateStyle: 'medium', timeStyle: 'short' });
  const text = `${item.list.domains.toLocaleString('es')} dominios · actualizada el ${updated}`;
  return item.list.error ? `${text}. La última actualización falló; se usa esta copia.` : text;
}

export default function Protections({ api, isAdmin }) {
  const [items, setItems] = useState(null);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState('');

  const load = useCallback(async () => {
    try {
      setItems(await api('/api/firewall/protections'));
      setError('');
    } catch (failure) {
      setError(failure.message || 'No se pudo cargar la protección.');
    }
  }, [api]);

  useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect -- carga inicial; el estado cambia tras la respuesta
    load();
    const timer = setInterval(load, REFRESH_MS);
    return () => clearInterval(timer);
  }, [load]);

  const toggle = async (item) => {
    setBusy(item.id);
    try {
      await api(`/api/firewall/protections/${item.id}`, { method: 'PATCH', body: { enabled: !item.enabled } });
      await load();
    } catch (failure) {
      setError(failure.message || 'No se pudo guardar el cambio.');
    }
    setBusy('');
  };

  return (
    <div className="space-y-4">
      {error && <Alert>{error}</Alert>}
      {!items && !error && <p className="text-sm text-gray-500">Cargando…</p>}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        {items?.map((item) => {
          const state = STATES[item.state] || STATES.unknown;
          return (
            <Card
              key={item.id}
              title={item.label}
              actions={(
                <div className="flex items-center gap-3 text-xs">
                  <span className={`font-semibold ${state.className}`} title={state.hint}>{state.label}</span>
                  {isAdmin && <Switch checked={item.enabled} disabled={busy === item.id} label={item.label} title={item.enabled ? 'Desactivar' : 'Activar'} onClick={() => toggle(item)} />}
                </div>
              )}
            >
              <p className="text-sm text-gray-300">{DETAILS[item.id]?.text}</p>
              <p className="mt-2 text-xs text-gray-500">{DETAILS[item.id]?.hint}</p>
              {item.enabled && <p className="mt-3 border-t border-gray-700 pt-3 text-xs text-gray-400">{listStatus(item)}</p>}
            </Card>
          );
        })}
      </div>
      <p className="text-xs text-gray-500">Se aplica a todos los equipos. Las listas son de HaGeZi (públicas) y se actualizan solas cada 12 horas.</p>
    </div>
  );
}
