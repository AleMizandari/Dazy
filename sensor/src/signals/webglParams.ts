import { hash53 } from '../crypto';
import { NA } from './utils';

/// Driver limits and extensions: harder to fake consistently than the renderer string.
export function webglParams() {
    const gl = document.createElement('canvas').getContext('webgl');
    if (!gl) return NA;
    const names = ['MAX_TEXTURE_SIZE', 'MAX_RENDERBUFFER_SIZE', 'MAX_VERTEX_ATTRIBS', 'MAX_VIEWPORT_DIMS',
        'MAX_COMBINED_TEXTURE_IMAGE_UNITS', 'ALIASED_LINE_WIDTH_RANGE', 'ALIASED_POINT_SIZE_RANGE'] as const;
    const params = names.map(name => String(Array.from([gl.getParameter(gl[name])].flat())));
    const extensions = gl.getSupportedExtensions() ?? [];
    return {
        version: gl.getParameter(gl.VERSION),
        shading: gl.getParameter(gl.SHADING_LANGUAGE_VERSION),
        params: hash53(params.join('|')),
        extensions: hash53(extensions.slice().sort().join(',')),
        extensionCount: extensions.length,
    };
}
