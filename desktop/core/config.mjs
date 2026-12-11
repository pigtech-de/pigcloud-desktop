import * as fs from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import { randomUUID } from 'node:crypto';
import { SyncError, requireObject, requireString } from './errors.mjs';

export const DEFAULT_SETTINGS = Object.freeze({
    pairs: [], poll_interval: 5, launch_on_startup: true, minimize_to_tray: true, linux_minimize_on_close: false, pc_path: null,
    allow_prerelease: false, appearance: null,
});

export function closeKeepsRunning(config, platform) {
    return platform === 'linux' ? config.linux_minimize_on_close : config.minimize_to_tray;
}

const THEME_ID = /^[a-z][a-z0-9-]{0,39}$/u;
const HEX_COLOR = /^#[0-9a-f]{6}$/iu;
const OWNER = /^[\w-]{1,64}$/u;

export function validateAppearance(raw) {
    if (raw === null || raw === undefined) return null;
    if (typeof raw !== 'object' || Array.isArray(raw)) throw new SyncError('invalidArgument');
    if (!THEME_ID.test(String(raw.theme))) throw new SyncError('invalidArgument');
    if (raw.base !== 'light' && raw.base !== 'dark') throw new SyncError('invalidArgument');
    if (!HEX_COLOR.test(String(raw.background)) || !HEX_COLOR.test(String(raw.surface))) {
        throw new SyncError('invalidArgument');
    }
    return { theme: raw.theme, base: raw.base, background: raw.background.toUpperCase(), surface: raw.surface.toUpperCase() };
}

export function configDirectory({ platform = process.platform, env = process.env, home = os.homedir() } = {}) {
    return platform === 'win32'
        ? path.win32.join(env.APPDATA || path.win32.join(home, 'AppData', 'Roaming'), 'pigcloud')
        : path.posix.join(env.XDG_CONFIG_HOME || path.posix.join(home, '.config'), 'pigcloud');
}

export function normalizeRemote(remote) {
    return remote.startsWith('/') ? remote.slice(1) : remote;
}

export function normalizeLocal(local, platform = process.platform) {
    const paths = platform === 'win32' ? path.win32 : path.posix;
    const normalized = paths.normalize(local);
    const stripped = normalized.replace(/[\\/]+$/u, '') || paths.parse(normalized).root;
    return platform === 'win32' ? stripped.toLowerCase() : stripped;
}

function within(child, parent, separator) {
    return child === parent || child.startsWith(parent.endsWith(separator) ? parent : parent + separator);
}

function sameCloud(left, right) {
    return !left.owner || !right.owner || left.owner === right.owner;
}

export function pairsOverlap(left, right, platform = process.platform) {
    const remote = [normalizeRemote(left.remote_path), normalizeRemote(right.remote_path)];
    if (sameCloud(left, right) && (remote.includes('') || within(remote[0], remote[1], '/') || within(remote[1], remote[0], '/'))) return true;
    const fold = value => platform === 'darwin' ? value.toLowerCase() : value;
    const local = [fold(normalizeLocal(left.mount_point, platform)), fold(normalizeLocal(right.mount_point, platform))];
    const separator = platform === 'win32' ? '\\' : '/';
    return within(local[0], local[1], separator) || within(local[1], local[0], separator);
}

function validatePair(pair, platform) {
    if (!pair || typeof pair !== 'object' || Array.isArray(pair)) throw new SyncError('invalidArgument');
    const remote = requireString(pair.remote_path, { empty: true });
    const local = requireString(pair.mount_point);
    const paths = platform === 'win32' ? path.win32 : path.posix;
    if ((!paths.isAbsolute(local) && !(platform === 'win32' && /^[a-z]:$/iu.test(local)))
        || normalizeRemote(remote).split('/').some(part => part === '.' || part === '..')
        || remote.includes('\\') || remote.startsWith('//')) throw new SyncError('invalidArgument');
    if (pair.sync_dir !== undefined && (typeof pair.sync_dir !== 'string' || !paths.isAbsolute(pair.sync_dir)
        || normalizeLocal(pair.sync_dir, platform) !== normalizeLocal(local, platform))) throw new SyncError('invalidArgument');
    if ((pair.owner !== undefined && (typeof pair.owner !== 'string' || !OWNER.test(pair.owner)))
        || (pair.run !== undefined && typeof pair.run !== 'boolean')
        || (pair.held !== undefined && typeof pair.held !== 'boolean')) throw new SyncError('invalidArgument');
    return { ...pair, remote_path: remote || '/', mount_point: local };
}

function duplicate(pair, others, platform) {
    return others.some(other => normalizeLocal(other.mount_point, platform) === normalizeLocal(pair.mount_point, platform)
        || (sameCloud(pair, other) && normalizeRemote(other.remote_path) === normalizeRemote(pair.remote_path)));
}

function appearanceOrNull(raw) {
    try {
        return validateAppearance(raw);
    } catch {
        return null;
    }
}

export function validateConfig(raw, platform = process.platform) {
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) throw new SyncError('invalidArgument');
    const config = { ...DEFAULT_SETTINGS, ...raw };
    if (!Array.isArray(config.pairs) || config.pairs.length > 100) throw new SyncError('invalidArgument');
    config.pairs = config.pairs.map(pair => validatePair(pair, platform));
    if (raw.pair && typeof raw.pair === 'object' && raw.pair.mount_point) {
        const legacy = validatePair(raw.pair, platform);
        if (!config.pairs.some(pair => normalizeLocal(pair.mount_point, platform) === normalizeLocal(legacy.mount_point, platform))) {
            config.pairs.unshift(legacy);
        }
    }
    delete config.pair;
    if (config.pairs.some((pair, index) => duplicate(pair, config.pairs.slice(0, index), platform))) {
        throw new SyncError('invalidArgument');
    }
    if (config.skipped_pairs !== undefined && (!Array.isArray(config.skipped_pairs) || config.skipped_pairs.length > 200)) {
        throw new SyncError('invalidArgument');
    }
    if (!Number.isInteger(config.poll_interval)) throw new SyncError('invalidArgument');
    config.poll_interval = Math.max(5, Math.min(3600, config.poll_interval));
    for (const field of ['launch_on_startup', 'minimize_to_tray', 'linux_minimize_on_close', 'allow_prerelease']) {
        if (typeof config[field] !== 'boolean') throw new SyncError('invalidArgument');
    }
    if (config.pc_path !== null) requireString(config.pc_path);
    config.appearance = appearanceOrNull(config.appearance);
    return config;
}

function readConfig(raw, platform) {
    if (!raw || typeof raw !== 'object' || Array.isArray(raw) || !Array.isArray(raw.pairs ?? []) || (raw.pairs?.length ?? 0) > 100
        || (raw.skipped_pairs !== undefined && !Array.isArray(raw.skipped_pairs))) return validateConfig(raw, platform);
    const pairs = [];
    const skipped = [...(raw.skipped_pairs || [])];
    for (const item of raw.pairs || []) {
        try {
            const pair = validatePair(item, platform);
            if (duplicate(pair, pairs, platform)) throw new SyncError('invalidArgument');
            pairs.push(pair);
        } catch {
            skipped.push(item);
        }
    }
    if (raw.pair && typeof raw.pair === 'object' && raw.pair.mount_point) {
        try {
            const legacy = validatePair(raw.pair, platform);
            if (!pairs.some(pair => normalizeLocal(pair.mount_point, platform) === normalizeLocal(legacy.mount_point, platform))) {
                if (duplicate(legacy, pairs, platform)) throw new SyncError('invalidArgument');
                pairs.unshift(legacy);
            }
        } catch {
            skipped.push(raw.pair);
        }
    }
    const next = { ...raw, pairs };
    delete next.pair;
    if (skipped.length) next.skipped_pairs = skipped;
    return validateConfig(next, platform);
}

export async function readAppearance({ directory = configDirectory(), io = fs } = {}) {
    try {
        return validateAppearance(JSON.parse(await io.readFile(path.join(directory, 'sync.json'), 'utf8')).appearance);
    } catch {
        return null;
    }
}

export class ConfigStore {
    constructor({ directory = configDirectory(), io = fs, platform = process.platform } = {}) {
        this.directory = directory;
        this.io = io;
        this.platform = platform;
        this.file = path.join(directory, 'sync.json');
        this.current = structuredClone(DEFAULT_SETTINGS);
        this.revision = 0;
        this.notice = null;
        this.writable = true;
    }

    async load() {
        try {
            this.current = readConfig(JSON.parse(await this.io.readFile(this.file, 'utf8')), this.platform);
            if (this.current.skipped_pairs?.length) this.notice = 'pairsSkipped';
        } catch (error) {
            if (error.code === 'ENOENT') return this.snapshot();
            this.notice = 'configUnreadable';
            this.writable = false;
            if (error instanceof SyntaxError || error instanceof SyncError) {
                try {
                    await this.io.rename(this.file, `${this.file}.${randomUUID()}.bad`);
                    this.writable = true;
                } catch {
                    this.writable = false;
                }
            }
        }
        return this.snapshot();
    }

    snapshot() {
        return { revision: this.revision, config: structuredClone(this.current), notice: this.notice };
    }

    async write(next) {
        const temp = `${this.file}.${randomUUID()}.tmp`;
        let handle;
        try {
            await this.io.mkdir(this.directory, { recursive: true, mode: 0o700 });
            handle = await this.io.open(temp, 'wx', 0o600);
            await handle.writeFile(JSON.stringify(next, null, 2) + '\n', 'utf8');
            await handle.sync();
            await handle.close();
            handle = null;
            await this.io.rename(temp, this.file);
        } catch {
            if (handle) await handle.close().catch(() => null);
            await this.io.unlink(temp).catch(() => null);
            throw new SyncError('saveFailed');
        }
        this.current = next;
    }

    async save(candidate, revision) {
        if (revision !== this.revision) throw new SyncError('staleSettings');
        if (!this.writable) throw new SyncError('configUnreadable');
        await this.write(validateConfig(candidate, this.platform));
        this.revision++;
        this.notice = null;
        return this.snapshot();
    }

    async savePairs(pairs) {
        if (!this.writable) throw new SyncError('configUnreadable');
        await this.write(validateConfig({ ...structuredClone(this.current), pairs }, this.platform));
    }

    async saveAppearance(appearance) {
        const next = validateAppearance(appearance);
        if (!this.writable) throw new SyncError('configUnreadable');
        if (JSON.stringify(this.current.appearance) === JSON.stringify(next)) return next;
        await this.write({ ...structuredClone(this.current), appearance: next });
        return next;
    }

    candidate(settings, owner = '') {
        requireObject(settings, ['revision', 'pairs', 'pollInterval', 'launchOnStartup', 'minimizeToTray', 'allowPrerelease']);
        if (!Array.isArray(settings.pairs)) throw new SyncError('invalidArgument');
        const next = structuredClone(this.current);
        const visible = next.pairs.filter(pair => !pair.owner || pair.owner === owner);
        const hidden = next.pairs.filter(pair => !visible.includes(pair));
        const changed = new Set();
        next.pairs = settings.pairs.map((pair, index) => {
            requireObject(pair, ['id', 'remotePath', 'mountPoint']);
            const old = visible.find(item => normalizeRemote(item.remote_path) === normalizeRemote(requireString(pair.remotePath, { empty: true })));
            const unchanged = old && normalizeLocal(old.mount_point, this.platform) === normalizeLocal(requireString(pair.mountPoint), this.platform);
            const kept = { ...old };
            if (!unchanged) {
                changed.add(index);
                delete kept.run;
                delete kept.held;
            }
            return { ...kept, ...(!old && owner ? { owner } : {}), remote_path: pair.remotePath, mount_point: pair.mountPoint,
                ...(!unchanged ? { sync_dir: pair.mountPoint } : {}) };
        }).concat(hidden);
        for (const index of changed) {
            const clash = next.pairs.filter((other, position) => position !== index && pairsOverlap(next.pairs[index], other, this.platform));
            if (clash.length) throw new SyncError(clash.every(other => hidden.includes(other)) ? 'otherAccountFolder' : 'overlappingPairs');
        }
        next.poll_interval = settings.pollInterval;
        next.launch_on_startup = settings.launchOnStartup;
        next[this.platform === 'linux' ? 'linux_minimize_on_close' : 'minimize_to_tray'] = settings.minimizeToTray;
        next.allow_prerelease = settings.allowPrerelease ?? next.allow_prerelease ?? false;
        return validateConfig(next, this.platform);
    }
}
