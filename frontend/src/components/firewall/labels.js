export const DAYS = ['Lun', 'Mar', 'Mié', 'Jue', 'Vie', 'Sáb', 'Dom'];

export const STATES = {
  applied: { label: 'Activa', className: 'text-green-400', hint: 'Confirmada y en funcionamiento' },
  pending: { label: 'Aplicando…', className: 'text-yellow-400', hint: 'Todavía no está confirmada' },
  scheduled: { label: 'Fuera de horario', className: 'text-blue-300', hint: 'Se activará sola en su horario' },
  disabled: { label: 'Desactivada', className: 'text-gray-500', hint: 'La desactivó el administrador' },
  expired: { label: 'Caducada', className: 'text-gray-500', hint: 'Pasó su fecha límite' },
  unknown: { label: 'Sin confirmar', className: 'text-red-400', hint: 'El servicio que la aplica no responde' },
};

export function shortAddress(value) {
  return value?.replace(/\/32$/, '') || '';
}

// Nombre legible de cada IP: equipo de la topología y persona a cargo.
export function addressNames(hosts, groups) {
  const names = new Map();
  for (const host of hosts) {
    for (const ip of host.ips || [host.ip]) names.set(ip, [host.label || host.name]);
  }
  for (const group of groups) {
    if (group.kind !== 'person') continue;
    for (const member of group.members) {
      const ip = shortAddress(member);
      names.set(ip, [...(names.get(ip) || []), group.name]);
    }
  }
  return names;
}

export function addressLabel(value, names, segments = []) {
  const address = shortAddress(value);
  const segment = segments.find((item) => item.subnet === address);
  if (segment) return `${segment.label} (${address})`;
  const known = names.get(address);
  return known ? `${known.join(' · ')} (${address})` : address;
}

export function sourceLabel(rule, { groups, names, segments }) {
  if (rule.source_group) {
    const group = groups.find((item) => item.id === rule.source_group);
    return group ? group.name : 'Grupo eliminado';
  }
  return rule.source ? addressLabel(rule.source, names, segments) : 'Todos los equipos';
}

export function scheduleLabel(schedule) {
  if (!schedule) return '';
  const { days, start, end } = schedule;
  const range = days.length > 2 && days.every((day, index) => index === 0 || day === days[index - 1] + 1);
  const text = days.length === 7 ? 'Todos los días' : range
    ? `${DAYS[days[0]]} a ${DAYS[days.at(-1)]}`
    : days.map((day) => DAYS[day]).join(', ');
  return start === end ? `${text}, 24 h desde ${start}` : `${text}, ${start}–${end}${start > end ? ' (+1 día)' : ''}`;
}
