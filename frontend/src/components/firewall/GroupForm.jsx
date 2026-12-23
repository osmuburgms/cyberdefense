import { useState } from 'react';
import { Loader2 } from 'lucide-react';
import { Chip, Dialog, FormField, INPUT, PRIMARY, SECONDARY } from './ui.jsx';
import { shortAddress } from './labels.js';

export default function GroupForm({ group, context, onSave, onClose }) {
  const [name, setName] = useState(group?.name || '');
  const [kind, setKind] = useState(group?.kind || 'group');
  const [members, setMembers] = useState(() => (group?.members || []).map(shortAddress).join('\n'));
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState('');
  const selected = members.split(/[\s,]+/).filter(Boolean);
  const options = [
    ...context.segments.map((segment) => [segment.subnet, segment.label]),
    ...context.hosts.flatMap((host) => (host.ips || [host.ip]).map((ip) => [ip, `${host.label || host.name} (${ip})`])),
  ];

  const toggle = (address) => {
    setMembers((selected.includes(address) ? selected.filter((item) => item !== address) : [...selected, address]).join('\n'));
  };

  const submit = async (event) => {
    event.preventDefault();
    setSaving(true);
    setError('');
    try {
      await onSave({ name, kind, members: selected });
    } catch (failure) {
      setError(failure.message || 'No se pudo guardar.');
      setSaving(false);
    }
  };

  return (
    <Dialog title={group ? `Editar «${group.name}»` : 'Nuevo grupo o persona'} onClose={onClose}>
      <form onSubmit={submit} className="flex min-h-0 flex-col">
        <div className="min-h-0 space-y-4 overflow-y-auto px-5 py-4">
          {error && <p role="alert" className="rounded border border-red-800 bg-red-900/30 px-3 py-2 text-xs text-red-400">{error}</p>}
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <FormField label="Tipo">
              <select className={INPUT} value={kind} onChange={(event) => setKind(event.target.value)}>
                <option value="group">Grupo de equipos</option>
                <option value="person">Persona responsable</option>
              </select>
            </FormField>
            <FormField label="Nombre">
              <input className={INPUT} value={name} maxLength={60} required autoFocus onChange={(event) => setName(event.target.value)} placeholder={kind === 'person' ? 'Ana Pérez' : 'Contabilidad'} />
            </FormField>
          </div>
          <div>
            <p className="mb-1 text-xs text-gray-400">{kind === 'person' ? 'Equipos a su cargo' : 'Equipos y redes'}</p>
            <div className="flex flex-wrap gap-1.5">
              {options.map(([address, label]) => (
                <Chip key={address} active={selected.includes(address)} onClick={() => toggle(address)}>{label}</Chip>
              ))}
            </div>
          </div>
          <FormField label="Direcciones (una por línea)" hint="Añade aquí equipos que no aparecen arriba. Deben tener IP fija o reservada.">
            <textarea className={`${INPUT} font-mono`} rows={4} value={members} onChange={(event) => setMembers(event.target.value)} />
          </FormField>
        </div>
        <div className="flex justify-end gap-2 border-t border-gray-700 px-5 py-3">
          <button type="button" onClick={onClose} className={SECONDARY}>Cancelar</button>
          <button type="submit" disabled={saving} className={PRIMARY}>
            {saving && <Loader2 size={13} className="animate-spin" />} Guardar
          </button>
        </div>
      </form>
    </Dialog>
  );
}
