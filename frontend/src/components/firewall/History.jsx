import { useCallback, useEffect, useState } from 'react';
import { Loader2, ShieldCheck } from 'lucide-react';
import { Alert, Card, SECONDARY } from './ui.jsx';
import { scheduleLabel, shortAddress, sourceLabel } from './labels.js';

const PAGE = 50;
const ACTIONS = { create: 'Creó', update: 'Editó', enable: 'Activó', disable: 'Desactivó', delete: 'Eliminó' };
const KINDS = { site: 'la regla de sitios', rule: 'la regla de red', group: 'el grupo o persona', protection: 'la protección' };
const SEALS = {
  confirmed: { label: 'Sellado', className: 'text-green-400' },
  pending: { label: 'Confirmando…', className: 'text-yellow-400' },
  queued: { label: 'En cola', className: 'text-yellow-400' },
  unconfirmed: { label: 'Sin confirmar', className: 'text-yellow-400' },
  error: { label: 'Sin sellar', className: 'text-red-400' },
  disabled: { label: 'Solana desactivado', className: 'text-gray-500' },
};
const FIELDS = {
  name: 'Nombre', action: 'Acción', source: 'Se aplica a', destination: 'Destino', protocol: 'Protocolo', ports: 'Puertos',
  categories: 'Categorías', services: 'Servicios', domains: 'Sitios', schedule: 'Horario', expires_at: 'Caduca', members: 'Equipos', kind: 'Tipo',
};

function readable(document, context) {
  if (!document) return {};
  const values = { ...document };
  // El origen puede ser una dirección o un grupo: se muestra como un solo dato.
  if ('source_group' in values) values.source = sourceLabel(values, context);
  if (values.action) values.action = values.action === 'block' ? 'Bloquear' : 'Permitir';
  if (values.categories) values.categories = values.categories.map((id) => context.catalog[id]?.label || id);
  if (values.members) values.members = values.members.map(shortAddress);
  if (values.destination) values.destination = shortAddress(values.destination);
  if (values.expires_at) values.expires_at = new Date(values.expires_at).toLocaleString('es', { dateStyle: 'medium', timeStyle: 'short' });
  if (values.kind) values.kind = values.kind === 'person' ? 'Persona' : 'Grupo';
  if (values.protocol) values.protocol = values.protocol === 'any' ? 'Todos' : values.protocol.toUpperCase();
  values.schedule = scheduleLabel(values.schedule);
  return Object.fromEntries(Object.keys(FIELDS).map((key) => [key, Array.isArray(values[key]) ? values[key].join(', ') : values[key] || '']));
}

function changes(entry, context) {
  if (entry.kind === 'protection' || entry.action === 'enable' || entry.action === 'disable') return [];
  const before = readable(entry.before, context);
  const after = readable(entry.after, context);
  return Object.keys(FIELDS)
    .filter((key) => key !== 'name' || entry.action === 'update')
    .filter((key) => (before[key] || '') !== (after[key] || ''))
    .map((key) => ({ label: FIELDS[key], before: before[key], after: after[key] }));
}

function verdict(result) {
  if (result.broken_at) {
    return { ok: false, text: `El historial fue alterado: el cambio n.º ${result.broken_at} no coincide con su huella.` };
  }
  if (result.seal === 'mismatch') {
    return { ok: false, text: `El historial fue alterado: el cambio n.º ${result.sealed} no coincide con lo sellado en Solana.` };
  }
  if (result.entries === 0) return { ok: true, text: 'Todavía no hay cambios que verificar.' };
  const base = `La cadena de ${result.entries} ${result.entries === 1 ? 'cambio está íntegra' : 'cambios está íntegra'}.`;
  if (result.seal === 'match') return { ok: true, text: `${base} Coincide con Solana hasta el cambio n.º ${result.sealed}.` };
  if (result.seal === 'unavailable') return { ok: null, text: `${base} No se pudo comparar con Solana: ${result.detail}` };
  return { ok: null, text: `${base} Aún no hay ningún cambio sellado en Solana para comparar.` };
}

export default function History({ api, context }) {
  const [entries, setEntries] = useState(null);
  const [more, setMore] = useState(false);
  const [error, setError] = useState('');
  const [result, setResult] = useState(null);
  const [verifying, setVerifying] = useState(false);

  const load = useCallback(async (before) => {
    try {
      const page = await api(`/api/firewall/history?limit=${PAGE}${before ? `&before=${before}` : ''}`);
      setEntries((previous) => (before ? [...previous, ...page] : page));
      setMore(page.length === PAGE);
      setError('');
    } catch (failure) {
      setError(failure.message || 'No se pudo cargar el historial.');
    }
  }, [api]);

  // eslint-disable-next-line react-hooks/set-state-in-effect -- carga inicial; el estado cambia tras la respuesta
  useEffect(() => { load(); }, [load]);

  const verify = async () => {
    setVerifying(true);
    try {
      const [checked] = await Promise.all([api('/api/firewall/history/verify'), load()]);
      setResult(verdict(checked));
    } catch (failure) {
      setError(failure.message || 'No se pudo verificar el historial.');
    }
    setVerifying(false);
  };

  return (
    <Card
      title="Historial de cambios"
      subtitle="Quién cambió qué. En Solana solo se publica la huella de cada cambio, no su contenido"
      actions={(
        <button type="button" className={SECONDARY} onClick={verify} disabled={verifying}>
          {verifying ? <Loader2 size={13} className="animate-spin" /> : <ShieldCheck size={13} />} Verificar integridad
        </button>
      )}
    >
      {error && <Alert>{error}</Alert>}
      {result && (
        <p role="status" className={`mb-3 rounded px-3 py-2 text-xs ${result.ok ? 'bg-green-900/30 text-green-400' : result.ok === false ? 'bg-red-900/30 text-red-400' : 'bg-yellow-900/30 text-yellow-400'}`}>
          {result.text}
        </p>
      )}
      {!entries && !error && <p className="text-sm text-gray-500">Cargando…</p>}
      {entries?.length === 0 && <p className="text-sm text-gray-400">Los cambios que hagas desde ahora aparecerán aquí.</p>}
      <ul className="divide-y divide-gray-700/60">
        {entries?.map((entry) => {
          const seal = SEALS[entry.blockchain_status] || SEALS.disabled;
          return (
            <li key={entry.id} className="flex items-start justify-between gap-4 py-2.5 text-xs">
              <div className="min-w-0">
                <p className="text-gray-300">
                  <span className="font-semibold text-gray-100">{entry.user}</span> {(ACTIONS[entry.action] || entry.action).toLowerCase()} {KINDS[entry.kind]} <span className="font-semibold text-gray-100">«{entry.name}»</span>
                </p>
                {changes(entry, context).map((change) => (
                  <p key={change.label} className="mt-0.5 break-words text-gray-400">
                    {change.label}: {entry.action === 'update' ? <>{change.before || 'vacío'} → {change.after || 'vacío'}</> : change.after || change.before}
                  </p>
                ))}
              </div>
              <div className="shrink-0 text-right">
                <p className="text-gray-400">{new Date(entry.at).toLocaleString('es', { dateStyle: 'medium', timeStyle: 'short' })}</p>
                <p className={`font-semibold ${seal.className}`} title={entry.blockchain_error || entry.blockchain_signature || undefined}>N.º {entry.id} · {seal.label}</p>
              </div>
            </li>
          );
        })}
      </ul>
      {more && <button type="button" className={`${SECONDARY} mt-3`} onClick={() => load(entries.at(-1).id)}>Ver más</button>}
    </Card>
  );
}
