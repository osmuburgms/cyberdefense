import { useEffect, useState } from 'react';
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { Card, Chip, FormField, INPUT } from './ui.jsx';
import { addressLabel } from './labels.js';

const PRESETS = [['Hoy', 1], ['7 días', 7], ['30 días', 30], ['90 días', 90]];
const REFRESH_MS = 15000;

function localDay(offset = 0) {
  const date = new Date();
  date.setDate(date.getDate() - offset);
  return `${date.getFullYear()}-${String(date.getMonth() + 1).padStart(2, '0')}-${String(date.getDate()).padStart(2, '0')}`;
}

function attemptsText(value) {
  return `${value.toLocaleString('es')} ${value === 1 ? 'intento' : 'intentos'}`;
}

function dayLabel(day) {
  return new Date(`${day}T12:00:00`).toLocaleDateString('es', { day: 'numeric', month: 'short' });
}

function Ranking({ data }) {
  const max = Math.max(...data.map((item) => item.attempts), 1);
  return (
    <ul className="space-y-2.5">
      {data.map((item) => (
        <li key={item.label} title={`${item.label}: ${attemptsText(item.attempts)}`}>
          <div className="mb-1 flex justify-between gap-3 text-xs">
            <span className="truncate text-gray-300">{item.label}</span>
            <span className="tabular-nums text-gray-200">{item.attempts.toLocaleString('es')}</span>
          </div>
          <div className="h-2" aria-hidden="true">
            <div className="h-full rounded-r" style={{ width: `${(item.attempts / max) * 100}%`, minWidth: 2, backgroundColor: 'var(--cd-cyan)' }} />
          </div>
        </li>
      ))}
    </ul>
  );
}

function ChartTooltip({ active, payload }) {
  if (!active || !payload?.length) return null;
  const { label, attempts } = payload[0].payload;
  return (
    <div className="rounded border border-gray-700 bg-gray-800 px-2.5 py-1.5 text-xs shadow-lg">
      <p className="font-semibold text-gray-100">{attemptsText(attempts)}</p>
      <p className="text-gray-400">{label}</p>
    </div>
  );
}

function Columns({ data, heading }) {
  const tick = { fill: 'var(--cd-muted)', fontSize: 11 };
  return (
    <>
      <div className="h-52">
        <ResponsiveContainer width="100%" height="100%">
          <BarChart data={data} margin={{ top: 8, right: 4, bottom: 0, left: 0 }} accessibilityLayer>
            <CartesianGrid vertical={false} stroke="var(--cd-line)" />
            <XAxis dataKey="label" tick={tick} tickLine={false} axisLine={{ stroke: 'var(--cd-line-strong)' }} minTickGap={16} />
            <YAxis allowDecimals={false} width={36} tick={tick} tickLine={false} axisLine={false} />
            <Tooltip content={<ChartTooltip />} cursor={{ fill: 'var(--cd-line)' }} isAnimationActive={false} />
            <Bar dataKey="attempts" fill="var(--cd-cyan)" maxBarSize={24} radius={[4, 4, 0, 0]} isAnimationActive={false} />
          </BarChart>
        </ResponsiveContainer>
      </div>
      <details className="mt-2 text-xs text-gray-400">
        <summary className="w-fit cursor-pointer hover:text-gray-200">Ver como tabla</summary>
        <div className="mt-2 max-h-48 overflow-y-auto">
          <table className="w-full">
            <thead><tr className="text-left text-gray-500"><th className="font-semibold">{heading}</th><th className="text-right font-semibold">Intentos</th></tr></thead>
            <tbody>
              {data.map((item) => <tr key={item.label}><td>{item.label}</td><td className="text-right tabular-nums">{item.attempts}</td></tr>)}
            </tbody>
          </table>
        </div>
      </details>
    </>
  );
}

export default function Stats({ api, context }) {
  const [filters, setFilters] = useState({ start: localDay(6), end: localDay(), client: '' });
  const [data, setData] = useState(null);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(true);
  const { names, hosts } = context;

  useEffect(() => {
    let alive = true;
    const query = new URLSearchParams(Object.entries(filters).filter(([, value]) => value));
    const load = async () => {
      try {
        const [stats, attempts] = await Promise.all([
          api(`/api/firewall/stats?${query}`),
          api(`/api/firewall/attempts?limit=50&${query}`),
        ]);
        if (!alive) return;
        setData({ stats, attempts });
        setError('');
      } catch (failure) {
        if (alive) setError(failure.message || 'No se pudieron cargar las estadísticas.');
      }
      if (alive) setLoading(false);
    };
    load();
    const timer = setInterval(load, REFRESH_MS);
    return () => { alive = false; clearInterval(timer); };
  }, [api, filters]);

  const change = (values) => {
    setLoading(true);
    setFilters((previous) => ({ ...previous, ...values }));
  };
  const stats = data?.stats;
  const clients = [...new Set([
    ...hosts.flatMap((host) => host.ips || [host.ip]),
    ...(stats?.clients || []).map((item) => item.label),
    ...(filters.client ? [filters.client] : []),
  ])];

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-end gap-3">
        <div className="flex gap-1.5 pb-1" role="group" aria-label="Período">
          {PRESETS.map(([label, days]) => (
            <Chip key={days} active={filters.end === localDay() && filters.start === localDay(days - 1)} onClick={() => change({ start: localDay(days - 1), end: localDay() })}>{label}</Chip>
          ))}
        </div>
        <FormField label="Desde"><input type="date" className={INPUT} value={filters.start} max={filters.end} onChange={(event) => event.target.value && change({ start: event.target.value })} /></FormField>
        <FormField label="Hasta"><input type="date" className={INPUT} value={filters.end} min={filters.start} max={localDay()} onChange={(event) => event.target.value && change({ end: event.target.value })} /></FormField>
        <FormField label="Equipo">
          <select className={INPUT} value={filters.client} onChange={(event) => change({ client: event.target.value })}>
            <option value="">Todos</option>
            {clients.map((ip) => <option key={ip} value={ip}>{addressLabel(ip, names)}</option>)}
          </select>
        </FormField>
      </div>

      {error && <p role="alert" className="rounded border border-red-800 bg-red-900/30 px-3 py-2 text-xs text-red-400">{error}</p>}
      {!stats && !error && <p className="text-sm text-gray-500">Cargando estadísticas…</p>}
      {stats && (
        <div className={`space-y-4 transition-opacity ${loading ? 'opacity-50' : ''}`}>
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
            {[
              ['Intentos bloqueados', stats.total],
              ['Sitios distintos', stats.total_targets],
              ['Equipos con intentos', stats.total_clients],
            ].map(([label, value]) => (
              <div key={label} className="cd-card rounded-lg border border-gray-700 bg-gray-800 p-4">
                <p className="text-xs text-gray-400">{label}</p>
                <p className="mt-1 text-2xl font-semibold text-gray-100">{value.toLocaleString('es')}</p>
              </div>
            ))}
          </div>
          {stats.total === 0 ? (
            <Card title="Sin intentos en este período">
              <p className="text-sm text-gray-400">Cuando un equipo intente abrir un sitio bloqueado, aparecerá aquí.</p>
            </Card>
          ) : (
            <>
              <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
                <Card title="Sitios más intentados"><Ranking data={stats.targets} /></Card>
                <Card title="Equipos con más intentos">
                  <Ranking data={stats.clients.map((item) => ({ ...item, label: addressLabel(item.label, names) }))} />
                </Card>
                <Card title="Por categoría"><Ranking data={stats.categories} /></Card>
              </div>
              <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
                {stats.days.length > 1 && (
                  <Card title="Intentos por día">
                    <Columns heading="Día" data={stats.days.map((item) => ({ ...item, label: dayLabel(item.label) }))} />
                  </Card>
                )}
                <Card title="Intentos por hora del día" subtitle={stats.days.length > 1 ? 'Suma de todos los días del período' : undefined}>
                  <Columns heading="Hora" data={stats.hours} />
                </Card>
              </div>
              <Card title="Últimos intentos" subtitle="Las consultas repetidas en 5 minutos cuentan como un intento">
                <div className="max-h-80 overflow-auto">
                  <table className="w-full text-xs">
                    <thead>
                      <tr className="border-b border-gray-700 text-left text-gray-500">
                        {['Fecha', 'Equipo', 'Sitio', 'Dirección consultada'].map((label) => <th key={label} className="py-2 pr-3 font-semibold">{label}</th>)}
                      </tr>
                    </thead>
                    <tbody>
                      {data.attempts.map((item) => (
                        <tr key={item.id} className="border-b border-gray-700/60 last:border-0">
                          <td className="whitespace-nowrap py-2 pr-3 text-gray-400">{new Date(item.last_at).toLocaleString('es')}</td>
                          <td className="py-2 pr-3 text-gray-300">{addressLabel(item.client, names)}</td>
                          <td className="py-2 pr-3 text-gray-200">{item.target}</td>
                          <td className="py-2 pr-3 font-mono text-gray-400">{item.domain}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </Card>
            </>
          )}
        </div>
      )}
    </div>
  );
}
