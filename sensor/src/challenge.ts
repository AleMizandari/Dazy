import { hash53 } from './crypto';
import type { Config } from './types';

// The server picks the inputs, so an answer recorded earlier or on another machine
// does not fit. What comes out depends on the real rendering and maths of this browser.

function prng(seed: number): () => number {
    // mulberry32
    let a = seed >>> 0;
    return () => {
        a = (a + 0x6d2b79f5) | 0;
        let t = Math.imul(a ^ (a >>> 15), 1 | a);
        t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
        return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
}

function canvasAnswer(text: string, seed: number): string {
    const rand = prng(seed);
    const canvas = document.createElement('canvas');
    canvas.width = 280;
    canvas.height = 80;
    const ctx = canvas.getContext('2d') as CanvasRenderingContext2D;
    const colour = () => `rgba(${(rand() * 256) | 0},${(rand() * 256) | 0},${(rand() * 256) | 0},${(0.4 + rand() * 0.6).toFixed(2)})`;

    for (let i = 0; i < 4; i++) {
        ctx.fillStyle = colour();
        ctx.beginPath();
        ctx.arc(rand() * 280, rand() * 80, 10 + rand() * 30, 0, Math.PI * 2);
        ctx.fill();
    }
    ctx.globalCompositeOperation = 'multiply';
    ctx.translate(140, 40);
    ctx.rotate((rand() - 0.5) * 0.3);
    ctx.font = `${14 + ((rand() * 10) | 0)}pt Arial`;
    ctx.textBaseline = 'middle';
    ctx.textAlign = 'center';
    ctx.fillStyle = colour();
    ctx.fillText(`${text} 😃`, 0, 0);
    ctx.strokeStyle = colour();
    ctx.bezierCurveTo(-120, rand() * 40, 120, -rand() * 40, 130, 20);
    ctx.stroke();
    return hash53(canvas.toDataURL());
}

function mathAnswer(seed: number): string {
    const x = 0.1 + (seed % 1000) / 1000;
    const values = [
        Math.sin(x), Math.cos(x), Math.tan(x), Math.exp(x), Math.log(x), Math.sqrt(x),
        Math.atan2(x, 0.7), Math.pow(x, 2.5), Math.sinh(x), Math.expm1(x), Math.cbrt(x), Math.log1p(x),
    ];
    return hash53(values.join(','));
}

export function solve(challenge: NonNullable<Config['challenge']>) {
    let canvas: string;
    try {
        canvas = canvasAnswer(challenge.text, challenge.seed);
    } catch {
        canvas = 'ERROR';
    }
    return { canvas, math: mathAnswer(challenge.seed) };
}
