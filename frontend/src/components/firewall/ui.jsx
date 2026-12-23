import { X } from 'lucide-react';

export const INPUT = 'w-full bg-gray-900 border border-gray-700 rounded px-2.5 py-2 text-sm text-gray-200 focus:outline-none focus:border-blue-500';
export const PRIMARY = 'inline-flex items-center gap-1.5 rounded bg-blue-600 px-3 py-2 text-xs font-semibold text-white hover:bg-blue-500 disabled:pointer-events-none disabled:opacity-40';
export const SECONDARY = 'inline-flex items-center gap-1.5 rounded border border-gray-700 px-3 py-2 text-xs text-gray-300 hover:bg-gray-700 disabled:pointer-events-none disabled:opacity-40';

export function Card({ title, subtitle, actions, children }) {
  return (
    <section className="cd-card min-w-0 bg-gray-800 p-4 rounded-lg border border-gray-700 shadow-lg">
      <div className="flex flex-wrap items-center justify-between mb-3 gap-2">
        <div className="min-w-0">
          <h2 className="text-sm font-semibold text-gray-200">{title}</h2>
          {subtitle && <p className="text-[11px] text-gray-500 mt-0.5">{subtitle}</p>}
        </div>
        {actions}
      </div>
      {children}
    </section>
  );
}

export function Dialog({ title, onClose, children }) {
  return (
    <div className="fixed inset-0 z-[70] flex items-center justify-center p-4" role="dialog" aria-modal="true" aria-label={title}>
      <button type="button" className="absolute inset-0 bg-black/60 backdrop-blur-sm" onClick={onClose} aria-label="Cerrar formulario" />
      <div className="modal-in relative flex max-h-[90vh] w-full max-w-2xl flex-col rounded-xl border border-gray-700 bg-gray-800 shadow-2xl">
        <div className="flex items-center justify-between gap-4 border-b border-gray-700 px-5 py-4">
          <h2 className="text-lg font-semibold text-gray-100">{title}</h2>
          <button type="button" onClick={onClose} className="rounded p-1 text-gray-400 hover:bg-gray-700 hover:text-gray-100" aria-label="Cerrar">
            <X size={18} />
          </button>
        </div>
        {children}
      </div>
    </div>
  );
}

export function FormField({ label, hint, children }) {
  return (
    <label className="block">
      <span className="mb-1 block text-xs text-gray-400">{label}</span>
      {children}
      {hint && <span className="mt-1 block text-[11px] text-gray-500">{hint}</span>}
    </label>
  );
}

export function Switch({ checked, label, title, disabled, onClick }) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={label}
      title={title}
      disabled={disabled}
      onClick={onClick}
      className={`relative h-5 w-9 shrink-0 rounded-full transition-colors disabled:opacity-40 ${checked ? 'bg-blue-600' : 'bg-gray-600'}`}
    >
      <span className={`absolute left-0.5 top-0.5 h-4 w-4 rounded-full bg-white transition-transform ${checked ? 'translate-x-4' : ''}`} />
    </button>
  );
}

export function Alert({ children }) {
  return <p role="alert" className="rounded border border-red-800 bg-red-900/30 px-3 py-2 text-xs text-red-400">{children}</p>;
}

export function Chip({ active, onClick, children, ...rest }) {
  return (
    <button
      type="button"
      aria-pressed={active}
      onClick={onClick}
      className={`rounded border px-2 py-1 text-xs transition-colors disabled:opacity-40 ${
        active ? 'border-blue-500 bg-blue-600/20 font-semibold text-blue-300' : 'border-gray-700 text-gray-300 hover:border-gray-500'
      }`}
      {...rest}
    >
      {children}
    </button>
  );
}
