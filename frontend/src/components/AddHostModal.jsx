import { useEffect, useState } from 'react';
import { Loader2, Server, X } from 'lucide-react';

const INPUT_CLASS = 'w-full bg-gray-900 border border-gray-700 rounded px-2.5 py-2 text-sm text-gray-200 focus:outline-none focus:border-blue-500';

export default function AddHostModal({ api, onClose, onCreated }) {
  const [segments, setSegments] = useState([]);
  const [form, setForm] = useState({
    name: '',
    ip: '',
    segment_id: 'servers',
    role: 'server',
    os: 'ubuntu',
  });
  const [loadingSegments, setLoadingSegments] = useState(true);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState('');
  const selectedSegment = segments.find((segment) => segment.id === form.segment_id);

  useEffect(() => {
    let active = true;
    api('/api/host-segments')
      .then((data) => {
        if (!active) return;
        if (!Array.isArray(data)) throw new Error('El backend devolvió segmentos inválidos.');
        setSegments(data);
      })
      .catch((loadError) => {
        if (active) setError(loadError.message || 'No se pudieron cargar los segmentos.');
      })
      .finally(() => {
        if (active) setLoadingSegments(false);
      });
    return () => { active = false; };
  }, [api]);

  const submit = async (event) => {
    event.preventDefault();
    setError('');
    setSaving(true);
    try {
      const result = await api('/api/hosts', {
        method: 'POST',
        body: { ...form, name: form.name.trim(), ip: form.ip.trim() },
      });
      if (!result?.host) throw new Error('El backend no confirmó el host creado.');
      onCreated(result.host);
    } catch (submitError) {
      setError(submitError.message || 'No se pudo crear el equipo.');
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="fixed inset-0 z-[70] flex items-center justify-center p-4" role="dialog" aria-modal="true" aria-labelledby="add-host-title">
      <button className="absolute inset-0 bg-black/60 backdrop-blur-sm" onClick={onClose} aria-label="Cerrar formulario" />
      <div className="modal-in relative w-full max-w-xl rounded-xl border border-gray-700 bg-gray-800 shadow-2xl">
        <div className="flex items-start justify-between gap-4 border-b border-gray-700 px-5 py-4">
          <div>
            <p className="flex items-center gap-2 text-[11px] uppercase tracking-wider text-gray-500">
              <Server size={14} className="text-blue-400" /> Aprovisionamiento SDN
            </p>
            <h2 id="add-host-title" className="mt-1 text-lg font-semibold text-gray-100">Añadir equipo</h2>
          </div>
          <button onClick={onClose} className="rounded p-1 text-gray-400 hover:bg-gray-700 hover:text-gray-100" aria-label="Cerrar">
            <X size={18} />
          </button>
        </div>

        <form onSubmit={submit} className="space-y-4 px-5 py-4">
          {error && <p role="alert" className="rounded border border-red-800 bg-red-900/20 px-3 py-2 text-xs text-red-300">{error}</p>}
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <label>
              <span className="mb-1 block text-[11px] text-gray-400">Nombre del equipo</span>
              <input
                className={`${INPUT_CLASS} font-mono`}
                value={form.name}
                onChange={(event) => setForm((previous) => ({ ...previous, name: event.target.value.toLowerCase() }))}
                placeholder="server6"
                pattern="[a-z][a-z0-9-]{1,31}"
                minLength={2}
                maxLength={32}
                required
                autoComplete="off"
              />
              <span className="mt-1 block text-[10px] text-gray-600">Minúsculas, números y guiones; 2-32 caracteres.</span>
            </label>

            <label>
              <span className="mb-1 block text-[11px] text-gray-400">Sistema operativo</span>
              <select className={INPUT_CLASS} value={form.os} disabled>
                <option value="ubuntu">Ubuntu (rootfs VNX disponible)</option>
              </select>
            </label>

            <label>
              <span className="mb-1 block text-[11px] text-gray-400">Dirección IPv4</span>
              <input
                className={`${INPUT_CLASS} font-mono`}
                value={form.ip}
                onChange={(event) => setForm((previous) => ({ ...previous, ip: event.target.value }))}
                placeholder={selectedSegment?.subnet?.replace(/0\/24$/, '20')}
                inputMode="decimal"
                required
              />
            </label>

            <label>
              <span className="mb-1 block text-[11px] text-gray-400">Segmento de red</span>
              <select
                className={INPUT_CLASS}
                value={form.segment_id}
                onChange={(event) => setForm((previous) => ({ ...previous, segment_id: event.target.value }))}
                disabled={loadingSegments || segments.length === 0}
                required
              >
                {segments.map((segment) => (
                  <option key={segment.id} value={segment.id}>{segment.label} · VLAN {segment.vlan}</option>
                ))}
              </select>
              {selectedSegment && <span className="mt-1 block text-[10px] font-mono text-gray-600">Red: {selectedSegment.subnet}</span>}
            </label>

            <label>
              <span className="mb-1 block text-[11px] text-gray-400">Tipo de equipo</span>
              <select
                className={INPUT_CLASS}
                value={form.role}
                onChange={(event) => setForm((previous) => ({ ...previous, role: event.target.value }))}
              >
                <option value="server">Servidor</option>
                <option value="pc">PC de laboratorio</option>
              </select>
            </label>
          </div>

          <p className="text-[11px] leading-relaxed text-gray-500">
            El agente del anfitrión creará el contenedor LXC y conectará su interfaz SDN a la VLAN del segmento.
            La IP debe estar libre y pertenecer a la subred seleccionada.
          </p>

          <div className="flex items-center justify-end gap-2 border-t border-gray-700 pt-4">
            <button type="button" onClick={onClose} className="rounded border border-gray-700 px-3 py-2 text-xs text-gray-300 hover:bg-gray-700">
              Cancelar
            </button>
            <button
              type="submit"
              disabled={saving || loadingSegments || segments.length === 0 || !form.name.trim() || !form.ip.trim()}
              className="inline-flex items-center gap-2 rounded bg-blue-600 px-3 py-2 text-xs font-semibold text-white hover:bg-blue-500 disabled:pointer-events-none disabled:opacity-40"
            >
              {saving && <Loader2 size={13} className="animate-spin" />}
              {saving ? 'Creando equipo…' : 'Crear y conectar'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
