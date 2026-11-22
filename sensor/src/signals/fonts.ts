// Which of a few telling fonts are installed. They follow the operating system,
// so they should agree with the platform the browser claims.
// Order is part of the wire format: append only.
const FONTS = [
    'Segoe UI', 'Calibri', 'Consolas', 'Cambria', 'Tahoma',
    'Helvetica Neue', 'Menlo', 'Lucida Grande', 'SF Pro Text', 'PingFang SC',
    'Ubuntu', 'DejaVu Sans', 'Liberation Sans', 'Cantarell', 'Noto Sans',
    'Roboto', 'Droid Sans', 'Arial', 'Courier New', 'Georgia',
    'Verdana', 'Times New Roman', 'Microsoft YaHei', 'Malgun Gothic',
];
const BASES = ['monospace', 'sans-serif', 'serif'];
const SAMPLE = 'mmmmmmmmmmlli';

export function fonts() {
    const ctx = document.createElement('canvas').getContext('2d') as CanvasRenderingContext2D;
    const width = (family: string) => {
        ctx.font = `72px ${family}`;
        return ctx.measureText(SAMPLE).width;
    };
    const baseWidths = BASES.map(width);
    // installed if it changes the width against any fallback
    const installed = FONTS.map(font => BASES.some((base, i) => width(`'${font}', ${base}`) !== baseWidths[i]));
    return {
        bitmask: installed.map(x => (x ? '1' : '0')).join(''),
        count: installed.filter(Boolean).length,
    };
}
