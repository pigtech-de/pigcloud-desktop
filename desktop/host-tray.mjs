export function nativeStrings(dictionaries, locale) {
    const language = String(locale).toLowerCase().startsWith('de') ? 'de' : 'en';
    return (key, values = {}) => {
        let text = dictionaries[language]?.[key] || dictionaries.en?.[key] || key;
        for (const [name, value] of Object.entries(values)) text = text.replaceAll(`{${name}}`, String(value));
        return text;
    };
}

import {anyRunning} from './host-appearance.mjs';

const STATE_KEYS = {
    running: 'desktopNativeStateRunning', starting: 'desktopNativeStateStarting', stopped: 'desktopNativeStateStopped',
    locked: 'desktopNativeStateLocked', attention: 'desktopNativeStateAttention', failed: 'desktopNativeStateAttention',
    stale: 'desktopNativeStateAttention', mismatch: 'desktopNativeStateAttention', notConfigured: 'desktopNativeStateSignIn',
    noCli: 'desktopNativeStateNoCli', unsupportedEndpoint: 'desktopNativeStateOtherServer',
};
const STARTABLE = new Set(['stopped', 'failed', 'stale', 'locked']);
const TROUBLED = new Set(['failed', 'stale', 'mismatch']);

export function needsAttention(pair) {
    const status = pair?.status;
    return TROUBLED.has(pair?.state) || Boolean(status && (status.conflictHeld > 0 || status.massDeleteHeld > 0
        || status.holdError || status.rootLost || status.authRefused));
}

export function trayState(snapshot) {
    return snapshot?.state === 'running' && (snapshot.pairs || []).some(needsAttention) ? 'attention' : snapshot?.state;
}

function stateLabel(state, t) {
    return t(STATE_KEYS[state] || 'desktopNativeStateUnavailable');
}

export function traySummary(snapshot, t) {
    return t('desktopNativeSummary', {state: stateLabel(trayState(snapshot), t)});
}

export function trayMenu(snapshot, t, actions) {
    const pairs = snapshot.pairs || [];
    const running = anyRunning(snapshot);
    const hostOnly = snapshot.hostOnly || {};
    const items = [
        {label: traySummary(snapshot, t), enabled: false},
        {type: 'separator'},
        {label: t('desktopNativeOpen'), click: actions.open},
        {label: t('desktopNativeSettings'), click: actions.settings},
        {label: t('desktopNativeStartAll'), enabled: pairs.some(pair => STARTABLE.has(pair.state)), click: () => actions.start()},
        {label: t('desktopNativeStopAll'), enabled: running || hostOnly.stoppableMounts > 0, click: () => actions.stop()},
    ];
    for (const pair of pairs) {
        const name = Array.from(String(pair.remotePath || '/')).filter(character => {
            const code = character.codePointAt(0);
            return code >= 0x20 && !(code >= 0x7f && code <= 0x9f)
                && !(code >= 0x202a && code <= 0x202e) && !(code >= 0x2066 && code <= 0x2069);
        }).join('').replaceAll('&', '&&');
        const active = pair.state === 'running' || pair.state === 'starting' || Boolean(hostOnly.stoppablePairs?.includes(pair.id));
        items.push({label: name, submenu: [
            {label: stateLabel(needsAttention(pair) ? 'attention' : pair.state, t), enabled: false},
            {type: 'separator'},
            {label: t('desktopNativeStart'), enabled: STARTABLE.has(pair.state), click: () => actions.start(pair.id)},
            {label: t('desktopNativeStop'), enabled: active, click: () => actions.stop(pair.id)},
            {label: t('desktopNativeOpenFolder'), click: () => actions.folder(pair.id)},
        ]});
    }
    items.push({type: 'separator'});
    const updates = snapshot.updates;
    if (updates?.downloaded && updates.installable) {
        items.push({label: t('desktopNativeUpdateReady'), click: actions.install});
    } else if (updates?.state === 'available' && updates.installable && !updates.waiting) {
        items.push({label: t('desktopNativeUpdateDownload'), click: actions.install});
    }
    if (running || hostOnly.otherMounts > 0) items.push({label: t('desktopNativeQuitKeepsSync'), enabled: false});
    items.push({label: t('desktopNativeQuit'), click: actions.quit});
    return items;
}

export function trayImageName(platform, systemUsesDark) {
    if (platform === 'darwin') return 'trayTemplate.png';
    return systemUsesDark ? 'tray-light.png' : 'tray-dark.png';
}

export function statusBitmap(bitmap, width, height, state, {template = false, scale = 1} = {}) {
    const result = Buffer.from(bitmap);
    const badge = 11 * scale;
    if (result.length !== width * height * 4 || width < badge + 1 || height < badge + 1) return result;
    const left = width - badge;
    const top = height - badge;
    const pixel = (x, y, shade) => {
        for (let dy = 0; dy < scale; dy++) for (let dx = 0; dx < scale; dx++) {
            const offset = ((top + y * scale + dy) * width + left + x * scale + dx) * 4;
            if (template && shade === 255) {
                result[offset + 3] = 0;
                continue;
            }
            result[offset] = result[offset + 1] = result[offset + 2] = shade;
            result[offset + 3] = 255;
        }
    };
    for (let y = 0; y < 11; y++) for (let x = 0; x < 11; x++) {
        const distance = (x - 5) ** 2 + (y - 5) ** 2;
        if (distance <= 25) pixel(x, y, distance > 16 ? 0 : 255);
    }
    const marks = state === 'running' ? [[2, 5], [3, 6], [4, 7], [5, 6], [6, 5], [7, 4], [8, 3]]
        : state === 'stopped' ? [[4, 3], [4, 4], [4, 5], [4, 6], [4, 7], [6, 3], [6, 4], [6, 5], [6, 6], [6, 7]]
            : state === 'starting' ? [[5, 3], [5, 4], [5, 5], [6, 5], [7, 5]]
                : [[5, 3], [5, 4], [5, 5], [5, 7]];
    for (const [x, y] of marks) pixel(x, y, 0);
    return result;
}
