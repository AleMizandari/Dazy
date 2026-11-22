import { NA } from './utils';

/// Renders a fixed tone offline (nothing is played); the sample values differ by audio stack.
export async function audio(): Promise<string> {
    const w = window as any;
    const Ctx = w.OfflineAudioContext || w.webkitOfflineAudioContext;
    if (!Ctx) return NA;

    const ctx = new Ctx(1, 5000, 44100);
    const osc = ctx.createOscillator();
    osc.type = 'triangle';
    osc.frequency.value = 10000;
    const comp = ctx.createDynamicsCompressor();
    comp.threshold.value = -50;
    comp.knee.value = 40;
    comp.ratio.value = 12;
    comp.attack.value = 0;
    comp.release.value = 0.25;
    osc.connect(comp);
    comp.connect(ctx.destination);
    osc.start(0);

    // older Safari reports through the event only
    const viaEvent = new Promise<AudioBuffer>(resolve => {
        ctx.oncomplete = (e: OfflineAudioCompletionEvent) => resolve(e.renderedBuffer);
    });
    const viaPromise = ctx.startRendering();
    const buffer: AudioBuffer = await (viaPromise ? Promise.race([viaPromise, viaEvent]) : viaEvent);

    const samples = buffer.getChannelData(0).subarray(4500);
    let sum = 0;
    for (let i = 0; i < samples.length; i++) sum += Math.abs(samples[i]!);
    return sum.toString();
}
