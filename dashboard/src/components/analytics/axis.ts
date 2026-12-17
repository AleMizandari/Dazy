// What the charts' axes say.

export interface Series {
  name: string;
  color: string;
  values: number[];
}

/// The charts' colours, by what they show.
export const BLUE = "#2563eb";
export const ORANGE = "#ea6a2f";
export const GREEN = "#16a37a";

/// Round ticks from 0 up to at least `max`: three steps of a round size.
export function ticks(max: number): { max: number; ticks: number[] } {
  if (max <= 0) return { max: 1, ticks: [0] };
  const raw = max / 3;
  const power = 10 ** Math.floor(Math.log10(raw));
  // counts: never a step of less than one
  const step = Math.max(1, [1, 1.5, 2, 2.5, 3, 5, 7.5, 10].map((m) => m * power).find((s) => s >= raw) ?? raw);
  return { max: step * 3, ticks: [0, step, step * 2, step * 3] };
}

/// Where along the axis times are written: fewer when live, where they are minutes apart.
export function marks(range: string): number[] {
  return range === "live" ? [0, 0.5, 1] : [0, 0.25, 0.5, 0.75, 1];
}

/// A time on the axis: the clock for a day or less, the weekday for a week,
/// how long ago when live; `long` for the tooltip.
export function tickLabel(at: number, range: string, long = false): string {
  const date = new Date(at * 1000);
  const clock = date.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", hour12: false });
  if (range === "live") {
    const ago = Math.round(Date.now() / 1000 - at);
    return long ? date.toLocaleTimeString([], { hour12: false }) : ago <= 0 ? "Now" : `−${Math.max(1, Math.round(ago / 60))} min`;
  }
  if (range === "week") return long ? `${date.toLocaleDateString([], { weekday: "short", day: "numeric", month: "short" })} ${clock}` : date.toLocaleDateString([], { weekday: "short" });
  return clock;
}
