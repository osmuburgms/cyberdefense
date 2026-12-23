import { useState } from 'react';
import { Loader2 } from 'lucide-react';
import { Chip, Dialog, FormField, INPUT, PRIMARY, SECONDARY } from './ui.jsx';
import { DAYS, addressLabel, shortAddress } from './labels.js';

function toLocalInput(iso) {
  if (!iso) return '';
  const date = new Date(iso);
  return new Date(date.getTime() - date.getTimezoneOffset() * 60000).toISOString().slice(0, 16);
}

function toggled(list, value) {
  return list.includes(value) ? list.filter((item) => item !== value) : [...list, value];
}

function SourceField({ form, set, context }) {
  const { segments, hosts, groups, names } = context;
  const networks = segments.map((segment) => segment.subnet);
  const addresses = hosts.flatMap((host) => host.ips || [host.ip]);
  const source = shortAddress(form.source);
  const known = !source || networks.includes(source) || addresses.includes(source);
  const [custom, setCustom] = useState(!known);
  const value = custom ? 'custom' : form.source_group ? `group:${form.source_group}` : source ? `net:${source}` : '';

  const choose = (next) => {
    setCustom(next === 'custom');
    set({
      source: next.startsWith('net:') ? next.slice(4) : null,
      source_group: next.startsWith('group:') ? next.slice(6) : null,
    });
  };

  return (
    <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
      <FormField label="¿A quién se aplica?">
        <select className={INPUT} value={value} onChange={(event) => choose(event.target.value)}>
          <option value="">Todos los equipos</option>
          <optgroup label="Redes">
            {segments.map((segment) => <option key={segment.id} value={`net:${segment.subnet}`}>{segment.label} ({segment.subnet})</option>)}
          </optgroup>
          {['group', 'person'].map((kind) => {
            const items = groups.filter((group) => group.kind === kind);
            return items.length > 0 && (
              <optgroup key={kind} label={kind === 'group' ? 'Grupos' : 'Personas'}>
                {items.map((group) => <option key={group.id} value={`group:${group.id}`}>{group.name}</option>)}
              </optgroup>
            );
          })}
          <optgroup label="Equipos">
            {addresses.map((ip) => <option key={ip} value={`net:${ip}`}>{addressLabel(ip, names)}</option>)}
          </optgroup>
          <option value="custom">Otra IP o red…</option>
        </select>
      </FormField>
      {custom && (
        <FormField label="IP o red" hint="Por ejemplo 192.168.20.0/24">
          <input className={`${INPUT} font-mono`} value={form.source || ''} onChange={(event) => set({ source: event.target.value })} required />
        </FormField>
      )}
    </div>
  );
}

function SiteTargets({ form, set, catalog }) {
  return (
    <>
      <fieldset>
        <legend className="mb-1 text-xs text-gray-400">Categorías y servicios</legend>
        <div className="max-h-64 space-y-3 overflow-y-auto rounded border border-gray-700 bg-gray-900/40 p-3">
          {Object.entries(catalog).map(([id, category]) => {
            const whole = form.categories.includes(id);
            return (
              <div key={id}>
                <label className="mb-1.5 flex w-fit cursor-pointer items-center gap-2 text-xs font-semibold text-gray-200">
                  <input type="checkbox" checked={whole} onChange={() => set({ categories: toggled(form.categories, id) })} />
                  {category.label} <span className="font-normal text-gray-500">(toda la categoría)</span>
                </label>
                <div className="flex flex-wrap gap-1.5">
                  {Object.keys(category.services).map((service) => (
                    <Chip
                      key={service}
                      disabled={whole}
                      active={whole || form.services.includes(service)}
                      onClick={() => set({ services: toggled(form.services, service) })}
                    >
                      {service}
                    </Chip>
                  ))}
                </div>
              </div>
            );
          })}
        </div>
      </fieldset>
      <FormField label="Otros sitios (uno por línea)" hint="Puedes pegar la dirección completa. Incluye también sus subdominios.">
        <textarea
          className={`${INPUT} font-mono`}
          rows={3}
          value={form.domains}
          onChange={(event) => set({ domains: event.target.value })}
          placeholder="ejemplo.com"
        />
      </FormField>
    </>
  );
}

function NetworkTargets({ form, set }) {
  const withPorts = form.protocol === 'tcp' || form.protocol === 'udp';
  return (
    <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
      <FormField label="IP o red de destino" hint="Vacío: cualquier destino">
        <input className={`${INPUT} font-mono`} value={form.destination || ''} onChange={(event) => set({ destination: event.target.value })} placeholder="203.0.113.10" />
      </FormField>
      <FormField label="Protocolo">
        <select className={INPUT} value={form.protocol} onChange={(event) => set({ protocol: event.target.value })}>
          <option value="any">Todos</option>
          <option value="tcp">TCP</option>
          <option value="udp">UDP</option>
          <option value="icmp">ICMP (ping)</option>
        </select>
      </FormField>
      <FormField label="Puertos de destino" hint={withPorts ? 'Separados por comas. Vacío: todos' : 'Solo con TCP o UDP'}>
        <input className={`${INPUT} font-mono disabled:opacity-40`} value={withPorts ? form.ports : ''} disabled={!withPorts} onChange={(event) => set({ ports: event.target.value })} placeholder="80, 443" />
      </FormField>
    </div>
  );
}

export default function RuleForm({ kind, rule, context, onSave, onClose }) {
  const isSite = kind === 'sites';
  const [form, setForm] = useState(() => ({
    name: '', action: 'block', source: null, source_group: null, schedule: null, enabled: true,
    ...(isSite
      ? { categories: [], services: [] }
      : { destination: '', protocol: 'any' }),
    ...rule,
    domains: rule?.domains?.join('\n') || '',
    ports: rule?.ports?.join(', ') || '',
    expires_at: toLocalInput(rule?.expires_at),
  }));
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState('');
  const set = (values) => setForm((previous) => ({ ...previous, ...values }));

  const submit = async (event) => {
    event.preventDefault();
    setError('');
    const body = {
      name: form.name,
      action: form.action,
      source: form.source || null,
      source_group: form.source_group || null,
      schedule: form.schedule,
      enabled: form.enabled,
      expires_at: form.expires_at ? new Date(form.expires_at).toISOString() : null,
    };
    if (isSite) {
      body.categories = form.categories;
      body.services = form.services;
      body.domains = form.domains.split(/[\s,]+/).filter(Boolean);
    } else {
      const withPorts = form.protocol === 'tcp' || form.protocol === 'udp';
      const ports = withPorts ? form.ports.split(/[\s,]+/).filter(Boolean).map(Number) : [];
      if (ports.some((port) => !Number.isInteger(port) || port < 1 || port > 65535)) {
        setError('Los puertos deben ser números entre 1 y 65535, separados por comas.');
        return;
      }
      body.destination = form.destination?.trim() || null;
      body.protocol = form.protocol;
      body.ports = ports;
    }
    setSaving(true);
    try {
      await onSave(body);
    } catch (failure) {
      setError(failure.message || 'No se pudo guardar la regla.');
      setSaving(false);
    }
  };

  const schedule = form.schedule;
  return (
    <Dialog title={`${rule ? 'Editar' : 'Nueva'} regla de ${isSite ? 'sitios' : 'red'}`} onClose={onClose}>
      <form onSubmit={submit} className="flex min-h-0 flex-col">
        <div className="min-h-0 space-y-4 overflow-y-auto px-5 py-4">
          {error && <p role="alert" className="rounded border border-red-800 bg-red-900/30 px-3 py-2 text-xs text-red-400">{error}</p>}
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <FormField label="Nombre">
              <input className={INPUT} value={form.name} maxLength={80} required autoFocus onChange={(event) => set({ name: event.target.value })} placeholder="Laboratorio 1 sin redes sociales" />
            </FormField>
            <FormField label="Acción" hint={form.action === 'allow' ? 'Una excepción: prevalece sobre las reglas que bloquean.' : undefined}>
              <select className={INPUT} value={form.action} onChange={(event) => set({ action: event.target.value })}>
                <option value="block">Bloquear</option>
                <option value="allow">Permitir (excepción)</option>
              </select>
            </FormField>
          </div>
          {isSite ? <SiteTargets form={form} set={set} catalog={context.catalog} /> : <NetworkTargets form={form} set={set} />}
          <SourceField form={form} set={set} context={context} />

          <div className="space-y-3 border-t border-gray-700 pt-4">
            <label className="flex w-fit cursor-pointer items-center gap-2 text-sm text-gray-200">
              <input
                type="checkbox"
                checked={Boolean(schedule)}
                onChange={(event) => set({ schedule: event.target.checked ? { days: [0, 1, 2, 3, 4], start: '08:00', end: '17:00' } : null })}
              />
              Aplicar solo en un horario
            </label>
            {schedule && (
              <div className="flex flex-wrap items-end gap-3">
                <div className="flex flex-wrap gap-1" role="group" aria-label="Días">
                  {DAYS.map((label, day) => (
                    <Chip key={label} active={schedule.days.includes(day)} onClick={() => set({ schedule: { ...schedule, days: toggled(schedule.days, day) } })}>{label}</Chip>
                  ))}
                </div>
                {[['start', 'Desde'], ['end', 'Hasta']].map(([field, label]) => (
                  <FormField key={field} label={label}>
                    <input type="time" className={INPUT} value={schedule[field]} required onChange={(event) => set({ schedule: { ...schedule, [field]: event.target.value } })} />
                  </FormField>
                ))}
                {schedule.start >= schedule.end && <p className="pb-2 text-[11px] text-gray-500">Termina al día siguiente.</p>}
              </div>
            )}
            <div className="max-w-xs">
              <FormField label="Caduca el (opcional)">
                <input type="datetime-local" className={INPUT} value={form.expires_at} onChange={(event) => set({ expires_at: event.target.value })} />
              </FormField>
            </div>
          </div>
        </div>
        <div className="flex justify-end gap-2 border-t border-gray-700 px-5 py-3">
          <button type="button" onClick={onClose} className={SECONDARY}>Cancelar</button>
          <button type="submit" disabled={saving || (schedule && schedule.days.length === 0)} className={PRIMARY}>
            {saving && <Loader2 size={13} className="animate-spin" />} Guardar
          </button>
        </div>
      </form>
    </Dialog>
  );
}
