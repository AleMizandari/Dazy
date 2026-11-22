export function navigatorPropertyDescriptors() {
    const properties = ['deviceMemory', 'hardwareConcurrency', 'language', 'languages', 'platform'];

    const results: string[] = [];

    for (const property of properties) {
        if (!(property in navigator)) {
            continue;
        }

        const res = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(navigator), property);

        if (!res) {
            results.push('0');
        } else if (typeof res.get === 'function') {
            results.push('1');
        } else {
            results.push('2');
        }
    }

    return results.join('');
}