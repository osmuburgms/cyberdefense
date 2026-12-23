import { useCallback, useEffect, useMemo, useState } from 'react';
import { Pencil, Plus, Trash2 } from 'lucide-react';
import GroupForm from '../components/firewall/GroupForm.jsx';
import RuleForm from '../components/firewall/RuleForm.jsx';
import Stats from '../components/firewall/Stats.jsx';
import { Card, PRIMARY } from '../components/firewall/ui.jsx';
import { STATES, addressLabel, addressNames, scheduleLabel, sourceLabel } from '../components/firewall/labels.js';

const REFRESH_MS = 4000;
const TABS = [
  { id: 'sites', label: 'Sitios y servicios' },
  { id: 'rules', label: 'IP y puertos' },
  { id: 'groups', label: 'Grupos y personas' },
  { id: 'stats', label: 'Estadísticas', admin: true },
];
const RULES_INFO = {
  sites: {
    subtitle: 'Lo bloqueado no carga en el navegador ni en las aplicaciones que usan ese sitio',
    empty: 'Ningún sitio bloqueado todavía.',
    service: 'El DNS del firewall no responde: los equipos pueden quedarse sin abrir sitios.',
  },
  rules: {
    subtitle: 'Para servicios que se identifican por dirección o puerto. Un bloqueo por ataque siempre prevalece',
    empty: 'Ninguna regla de red todavía.',
    service: 'El motor del firewall no responde: los cambios no llegarán al switch.',
  },
};

function targetLabel(kind, rule, catalog) {
  if (kind === 'sites') {
    return [...rule.categories.map((id) => catalog[id]?.label || id), ...rule.services, ...rule.domains].join(', ');
  }
  const service = rule.protocol === 'any' ? 'todo el tráfico' : `${rule.protocol.toUpperCase()}${rule.ports.length ? ` ${rule.ports.join(', ')}` : ''}`;
  return `${rule.destination?.replace(/\/32$/, '') || 'Cualquier destino'} · ${service}`;
}

function IconButton({ label, onClick, danger, children }) {
  return (
    <button type="button" onClick={onClick} title={label} aria-label={label} className={`rounded p-1.5 text-gray-400 hover:bg-gray-700 ${danger ? 'hover:text-red-300' : 'hover:text-gray-100'}`}>
      {children}
    </button>
  );
}

function RulesTable({ kind, rules, context, isAdmin, onToggle, onEdit, onDelete }) {
  return (
    <div className="overflow-x-auto">
      <table className="w-full text-xs">
        <thead>
          <tr className="border-b border-gray-700 text-left text-gray-500">
            {['Regla', kind === 'sites' ? 'Sitios' : 'Destino', 'Se aplica a', 'Vigencia', 'Estado'].map((label) => <th key={label} className="py-2 pr-3 font-semibold">{label}</th>)}
            {isAdmin && <th className="py-2 text-right font-semibold">Acciones</th>}
          </tr>
        </thead>
        <tbody>
          {rules.map((rule) => {
            const state = STATES[rule.state] || STATES.unknown;
            return (
              <tr key={rule.id} className="border-b border-gray-700/60 align-top last:border-0">
                <td className="py-2.5 pr-3">
                  <p className="font-semibold text-gray-100">{rule.name}</p>
                  <p className={rule.action === 'block' ? 'text-red-400' : 'text-green-400'}>{rule.action === 'block' ? 'Bloquear' : 'Permitir'}</p>
                </td>
                <td className="max-w-xs break-words py-2.5 pr-3 text-gray-300">{targetLabel(kind, rule, context.catalog)}</td>
                <td className="py-2.5 pr-3 text-gray-300">{sourceLabel(rule, context)}</td>
                <td className="py-2.5 pr-3 text-gray-400">
                  <p>{scheduleLabel(rule.schedule) || 'Siempre'}</p>
                  {rule.expires_at && <p>Hasta {new Date(rule.expires_at).toLocaleString('es', { dateStyle: 'medium', timeStyle: 'short' })}</p>}
                </td>
                <td className={`whitespace-nowrap py-2.5 pr-3 font-semibold ${state.className}`} title={state.hint}>{state.label}</td>
                {isAdmin && (
                  <td className="py-2 text-right">
                    <div className="inline-flex items-center gap-1">
                      <button
                        type="button"
                        role="switch"
                        aria-checked={rule.enabled}
                        aria-label={`Regla ${rule.name}`}
                        title={rule.enabled ? 'Desactivar' : 'Activar'}
                        onClick={() => onToggle(rule)}
                        className={`relative mr-1 h-5 w-9 rounded-full transition-colors ${rule.enabled ? 'bg-blue-600' : 'bg-gray-600'}`}
                      >
                        <span className={`absolute left-0.5 top-0.5 h-4 w-4 rounded-full bg-white transition-transform ${rule.enabled ? 'translate-x-4' : ''}`} />
                      </button>
                      <IconButton label={`Editar ${rule.name}`} onClick={() => onEdit(rule)}><Pencil size={14} /></IconButton>
                      <IconButton label={`Eliminar ${rule.name}`} danger onClick={() => onDelete(rule)}><Trash2 size={14} /></IconButton>
                    </div>
                  </td>
                )}
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

export default function Firewall({ api, isAdmin }) {
  const [tab, setTab] = useState('sites');
  const [lists, setLists] = useState({ sites: null, rules: null });
  const [groups, setGroups] = useState([]);
  const [inventory, setInventory] = useState({ catalog: {}, hosts: [], segments: [] });
  const [editing, setEditing] = useState(null); // { item } abre el formulario de la pestaña
  const [error, setError] = useState('');
  const isRules = tab === 'sites' || tab === 'rules';

  const refresh = useCallback(async () => {
    try {
      setGroups(await api('/api/firewall/groups'));
      if (tab === 'sites' || tab === 'rules') {
        const data = await api(`/api/firewall/${tab}`);
        setLists((previous) => ({ ...previous, [tab]: data }));
      }
      setError('');
    } catch (failure) {
      setError(failure.message || 'No se pudo cargar el firewall.');
    }
  }, [api, tab]);

  useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect -- carga inicial; el estado cambia tras la respuesta
    refresh();
    const timer = setInterval(refresh, REFRESH_MS);
    return () => clearInterval(timer);
  }, [refresh]);

  useEffect(() => {
    let alive = true;
    const paths = { catalog: '/api/firewall/catalog', hosts: '/api/hosts', segments: '/api/host-segments' };
    for (const [key, path] of Object.entries(paths)) {
      // El inventario solo aporta nombres: sin él, las reglas siguen funcionando.
      api(path).then((data) => {
        if (alive && data) setInventory((previous) => ({ ...previous, [key]: data }));
      }).catch(() => {});
    }
    return () => { alive = false; };
  }, [api]);

  const context = useMemo(
    () => ({ ...inventory, groups, names: addressNames(inventory.hosts, groups) }),
    [inventory, groups],
  );

  const run = async (request) => {
    try {
      await request();
      await refresh();
    } catch (failure) {
      window.alert(failure.message || 'No se pudo completar la acción.');
    }
  };
  const save = async (body) => {
    const id = editing.item?.id;
    await api(`/api/firewall/${tab}${id ? `/${id}` : ''}`, { method: id ? 'PUT' : 'POST', body });
    setEditing(null);
    await refresh();
  };
  const remove = (item) => {
    if (window.confirm(`¿Eliminar «${item.name}»?`)) run(() => api(`/api/firewall/${tab}/${item.id}`, { method: 'DELETE' }));
  };

  const addButton = isAdmin && (
    <button type="button" className={PRIMARY} onClick={() => setEditing({ item: null })}>
      <Plus size={14} /> {isRules ? 'Nueva regla' : 'Nuevo grupo o persona'}
    </button>
  );
  const list = lists[tab];

  return (
    <>
      <div className="space-y-4">
        <div className="flex gap-1 overflow-x-auto border-b border-gray-700" role="tablist" aria-label="Secciones del firewall">
          {TABS.filter((item) => !item.admin || isAdmin).map((item) => (
            <button
              key={item.id}
              type="button"
              role="tab"
              aria-selected={tab === item.id}
              onClick={() => { setTab(item.id); setEditing(null); }}
              className={`whitespace-nowrap border-b-2 px-3 py-2 text-sm ${tab === item.id ? 'border-blue-500 font-semibold text-gray-100' : 'border-transparent text-gray-400 hover:text-gray-100'}`}
            >
              {item.label}
            </button>
          ))}
        </div>

        {error && <p role="alert" className="rounded border border-red-800 bg-red-900/30 px-3 py-2 text-xs text-red-400">{error}</p>}

        {isRules && (
          <Card title={TABS.find((item) => item.id === tab).label} subtitle={RULES_INFO[tab].subtitle} actions={addButton}>
            {list && !list.service.online && <p role="alert" className="mb-3 rounded bg-yellow-900/30 px-3 py-2 text-xs text-yellow-400">{RULES_INFO[tab].service}</p>}
            {list?.service.online && list.service.error && <p role="alert" className="mb-3 rounded bg-yellow-900/30 px-3 py-2 text-xs text-yellow-400">Sin aplicar en el switch: {list.service.error}</p>}
            {!list ? <p className="text-sm text-gray-500">Cargando…</p> : list.rules.length === 0 ? <p className="text-sm text-gray-400">{RULES_INFO[tab].empty}</p> : (
              <RulesTable
                kind={tab}
                rules={list.rules}
                context={context}
                isAdmin={isAdmin}
                onToggle={(rule) => run(() => api(`/api/firewall/${tab}/${rule.id}`, { method: 'PATCH', body: { enabled: !rule.enabled } }))}
                onEdit={(item) => setEditing({ item })}
                onDelete={remove}
              />
            )}
          </Card>
        )}

        {tab === 'groups' && (
          <Card title="Grupos y personas" subtitle="Una regla puede aplicarse a un grupo o a todos los equipos de una persona" actions={addButton}>
            {groups.length === 0 ? <p className="text-sm text-gray-400">Todavía no hay grupos ni personas.</p> : (
              <ul className="divide-y divide-gray-700/60">
                {groups.map((group) => (
                  <li key={group.id} className="flex items-start justify-between gap-3 py-2.5 text-xs">
                    <div className="min-w-0">
                      <p className="font-semibold text-gray-100">{group.name} <span className="font-normal text-gray-500">· {group.kind === 'person' ? 'Persona' : 'Grupo'}</span></p>
                      <p className="mt-0.5 break-words text-gray-400">
                        {group.members.map((member) => addressLabel(member, context.names, context.segments)).join(', ') || 'Sin equipos: sus reglas no afectan a nadie'}
                      </p>
                    </div>
                    {isAdmin && (
                      <div className="flex shrink-0 gap-1">
                        <IconButton label={`Editar ${group.name}`} onClick={() => setEditing({ item: group })}><Pencil size={14} /></IconButton>
                        <IconButton label={`Eliminar ${group.name}`} danger onClick={() => remove(group)}><Trash2 size={14} /></IconButton>
                      </div>
                    )}
                  </li>
                ))}
              </ul>
            )}
          </Card>
        )}

        {tab === 'stats' && isAdmin && <Stats api={api} context={context} />}
      </div>

      {editing && isRules && <RuleForm kind={tab} rule={editing.item} context={context} onSave={save} onClose={() => setEditing(null)} />}
      {editing && tab === 'groups' && <GroupForm group={editing.item} context={context} onSave={save} onClose={() => setEditing(null)} />}
    </>
  );
}
