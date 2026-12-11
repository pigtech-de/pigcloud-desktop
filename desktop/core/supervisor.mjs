import { randomUUID } from 'node:crypto';
import net from 'node:net';
import { stat } from 'node:fs/promises';
import path from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { ConfigStore, normalizeRemote, normalizeLocal, closeKeepsRunning } from './config.mjs';
import { locateCli, CliRunner } from './cli.mjs';
import { readAccount, listRegistry, findPairEntry, canonicalEndpoint, DESKTOP_ENDPOINT } from './registry.mjs';
import { requestDaemon } from './ipc.mjs';
import { statusDetail, MOUNT_PROTOCOL } from './wire.mjs';
import { SyncError, publicError, requireObject, requireString } from './errors.mjs';

const STATE_RANK = ['stopped', 'running', 'starting', 'locked', 'mismatch', 'stale', 'failed', 'notConfigured', 'noCli', 'unsupportedEndpoint'];
export const STOP_ATTEMPT_MS = 250;
export const STOP_ATTEMPTS = 240;
export const STOP_PING_TIMEOUT_MS = 2000;
export const STOP_BUDGET_MS = STOP_ATTEMPT_MS * STOP_ATTEMPTS;
export const POLL_TIMEOUT_MS = 5000;
const PROBE_TTL_MS = 10 * 60 * 1000;
const LOCKED_PROBE_TTL_MS = 30000;
const COUNT_FIELDS = {
    pendingCount: 'pending_count', failedCount: 'failed_count', failedDownloadCount: 'failed_download_count',
    deferredCount: 'deferred_count', nextDueSeconds: 'next_due_seconds', cacheUsed: 'cache_used', cacheMax: 'cache_max',
    massDeleteHeld: 'mass_delete_held',
};

function projectStatus(raw) {
    const status = { online: raw.online === true, lastPoll: raw.last_poll || '', uptime: raw.uptime || '',
        watcherDegraded: raw.watcher_degraded === true,
        watcherError: ['watch_limit', 'watch_failed'].includes(raw.watcher_error) ? raw.watcher_error : '',
        rootLost: raw.root_lost === true, authRefused: raw.auth_refused === true, holdError: raw.hold_error === true, conflictHeld: 0 };
    for (const [field, wire] of Object.entries(COUNT_FIELDS)) status[field] = Math.max(0, raw[wire] || 0);
    return Object.assign(status, statusDetail(raw));
}

function preferences(config, platform) {
    return { launchOnStartup: config.launch_on_startup, minimizeToTray: closeKeepsRunning(config, platform),
        allowPrerelease: config.allow_prerelease === true };
}

export function portOpen(port, timeoutMs, connect = net.createConnection) {
    return new Promise(resolve => {
        let socket = null;
        let timer = null;
        const done = value => {
            clearTimeout(timer);
            socket?.destroy();
            resolve(value);
        };
        if (!Number.isInteger(port) || port < 1 || port > 65535) return done(false);
        timer = setTimeout(() => done(true), timeoutMs);
        try {
            socket = connect({ host: '127.0.0.1', port });
        } catch {
            return done(false);
        }
        socket.once('connect', () => done(true));
        socket.once('error', error => done(error?.code !== 'ECONNREFUSED'));
    });
}

export function processState(pid, kill = process.kill.bind(process)) {
    if (!Number.isInteger(pid) || pid <= 0) return 'unknown';
    try {
        kill(pid, 0);
        return 'alive';
    } catch (error) {
        return error?.code === 'ESRCH' ? 'gone' : error?.code === 'EPERM' ? 'alive' : 'unknown';
    }
}

export function createEngine(options) {
    return new SyncSupervisor(options);
}

export class SyncSupervisor {
    constructor({ directory, store = new ConfigStore({ directory }), bundledCliPath,
        locate = locateCli, runnerFactory = executable => new CliRunner(executable),
        accountReader = readAccount, registryReader = listRegistry, request = requestDaemon,
        platform = process.platform, applyPreferences = async () => null,
        polling = true, wait = delay, stopAttempts = STOP_ATTEMPTS, stopAttemptMs = STOP_ATTEMPT_MS,
        stopPingTimeoutMs = STOP_PING_TIMEOUT_MS, stopBudgetMs = STOP_BUDGET_MS, pollTimeoutMs = POLL_TIMEOUT_MS,
        inspect = stat, probePort = portOpen } = {}) {
        this.probePort = probePort;
        this.store = store;
        this.bundledCliPath = bundledCliPath;
        this.locate = locate;
        this.runnerFactory = runnerFactory;
        this.accountReader = accountReader;
        this.registryReader = registryReader;
        this.request = request;
        this.platform = platform;
        this.applyPreferences = applyPreferences;
        this.polling = polling;
        this.wait = wait;
        this.stopAttempts = stopAttempts;
        this.stopAttemptMs = stopAttemptMs;
        this.stopPingTimeoutMs = stopPingTimeoutMs;
        this.stopBudgetMs = stopBudgetMs;
        this.pollTimeoutMs = pollTimeoutMs;
        this.inspect = inspect;
        this.resumedKey = null;
        this.attempted = new WeakSet();
        this.updating = false;
        this.statusPending = null;
        this.statusTail = null;
        this.queue = Promise.resolve();
        this.listeners = new Set();
        this.pairs = [];
        this.account = null;
        this.accountKey = '';
        this.cliPath = null;
        this.runner = null;
        this.notice = null;
        this.timer = null;
        this.closing = false;
        this.initialized = false;
        this.sequence = 0;
        this.probe = null;
        this.unsupportedEndpoint = false;
        this.loginController = null;
        this.loginPromise = null;
    }

    enqueue(operation) {
        if (this.closing) return Promise.reject(new SyncError('shutdown'));
        const pending = this.queue.then(operation).catch(error => {
            throw error instanceof SyncError ? error : new SyncError('unavailable');
        });
        this.queue = pending.catch(() => null);
        return pending;
    }

    initialize() {
        return this.enqueue(async () => {
            if (this.initialized) return this.snapshot();
            await this.store.load();
            this.initialized = true;
            await this.refresh();
            await this.resume();
            this.schedule();
            return this.snapshot();
        });
    }

    schedule() {
        clearTimeout(this.timer);
        if (!this.polling || this.closing) return;
        this.timer = setTimeout(() => {
            this.status().catch(error => {
                this.notice = publicError(error);
                this.publish();
            }).finally(() => this.schedule());
        }, this.store.current.poll_interval * 1000);
        this.timer.unref?.();
    }

    async discover() {
        const account = await this.accountReader(this.store.directory);
        const key = account ? `${account.endpoint}|${account.owner}` : '';
        if (key !== this.accountKey) {
            this.pairs = [];
            this.probe = null;
            this.accountKey = key;
            this.store.revision++;
        }
        this.unsupportedEndpoint = !!account && account.endpoint !== DESKTOP_ENDPOINT;
        this.account = this.unsupportedEndpoint || !account?.owner ? null : account;
        const cliPath = await this.locate({ override: this.store.current.pc_path, bundledCliPath: this.bundledCliPath });
        if (cliPath !== this.cliPath) {
            this.cliPath = cliPath;
            this.runner = cliPath ? this.runnerFactory(cliPath) : null;
            this.probe = null;
        }
        this.reconcile();
    }

    requireAccount() {
        if (this.unsupportedEndpoint) throw new SyncError('unsupportedEndpoint');
        if (!this.account) throw new SyncError('notConfigured');
    }

    reconcile() {
        const owner = this.account?.owner || '';
        this.pairs = this.store.current.pairs.filter(config => !config.owner || config.owner === owner).map(config => {
            const previous = this.pairs.find(pair => normalizeRemote(pair.config.remote_path) === normalizeRemote(config.remote_path)
                && normalizeLocal(pair.config.mount_point, this.platform) === normalizeLocal(config.mount_point, this.platform));
            if (previous) {
                previous.config = config;
                return previous;
            }
            return { id: randomUUID(), config, state: 'stopped', error: null, status: null };
        });
    }

    async unlocked(force = false) {
        if (!this.runner || !this.account) return false;
        if (!force && this.probe && Date.now() - this.probe.at < (this.probe.value ? PROBE_TTL_MS : LOCKED_PROBE_TTL_MS)) return this.probe.value;
        const value = await this.runner.probe();
        this.probe = { value, at: Date.now() };
        return value;
    }

    async refresh() {
        await this.discover();
        let entries;
        try {
            entries = await this.registryReader(this.store.directory);
        } catch {
            this.notice = publicError(new SyncError('unavailable'));
            for (const pair of this.pairs) {
                pair.state = 'stale';
                pair.status = null;
            }
            this.hostOnly = null;
            this.publish();
            return;
        }
        if (this.notice?.code === 'unavailable') this.notice = null;
        let probing;
        const observed = [];
        await Promise.all(this.pairs.map(async pair => {
            pair.status = null;
            if (this.unsupportedEndpoint) pair.state = 'unsupportedEndpoint';
            else if (!this.runner) pair.state = 'noCli';
            else if (!this.account) pair.state = 'notConfigured';
            else {
                const entry = findPairEntry(entries, pair.config, this.account, this.platform);
                if (!entry) {
                    const incompatible = entries.some(item => normalizeRemote(item.remote_path) === normalizeRemote(pair.config.remote_path));
                    pair.state = incompatible ? 'mismatch' : await (probing ??= this.unlocked()) ? 'stopped' : 'locked';
                } else {
                    try {
                        const raw = await this.bounded(this.request(entry, 'status'));
                        if (raw.mode !== 'sync' || normalizeRemote(raw.remote_path) !== normalizeRemote(pair.config.remote_path)
                            || normalizeLocal(raw.mount_point, this.platform) !== normalizeLocal(pair.config.mount_point, this.platform)) {
                            throw new SyncError('identityMismatch');
                        }
                        const status = projectStatus(raw);
                        const queued = status.pendingCount - status.deferredCount;
                        if (queued > 0) status.conflictHeld = Math.min(queued, await this.conflictCount(entry));
                        pair.status = status;
                        pair.state = 'running';
                        pair.error = null;
                        this.attempted.add(pair);
                        observed.push([pair, { run: true, owner: this.account.owner,
                            held: status.rootLost || status.authRefused || status.holdError || undefined }]);
                    } catch (error) {
                        pair.state = error.code === 'identityMismatch' ? 'mismatch' : 'stale';
                    }
                }
            }
        }));
        await this.remember(observed);
        await this.countMounts(entries);
        this.publish();
    }

    async countMounts(entries) {
        const shown = new Set();
        for (const pair of this.account ? this.pairs : []) {
            const entry = findPairEntry(entries, pair.config, this.account, this.platform);
            if (entry && (pair.state === 'running' || pair.state === 'starting')) shown.add(entry);
        }
        const others = await this.liveEntries(entries.filter(entry => !shown.has(entry)));
        const stoppablePairs = (this.account ? this.pairs : [])
            .filter(pair => (pair.state === 'stale' || pair.state === 'mismatch') && findPairEntry(others, pair.config, this.account, this.platform))
            .map(pair => pair.id);
        this.hostOnly = { otherMounts: others.length, stoppableMounts: this.stopAllTargets(others).length, stoppablePairs };
    }

    async liveEntries(entries) {
        const alive = await Promise.all(entries.map(async entry =>
            processState(entry.pid) !== 'gone' && await this.probePort(entry.port, MOUNT_PROTOCOL.connectTimeoutMs)));
        return entries.filter((_entry, index) => alive[index]);
    }

    async liveMountCount() {
        let unreadable = 0;
        const entries = await this.registryReader(this.store.directory, undefined, () => { unreadable++; });
        return unreadable + (await this.liveEntries(entries)).length;
    }

    bounded(work) {
        let timer;
        const timeout = new Promise((_resolve, reject) => {
            timer = setTimeout(() => reject(new SyncError('unavailable')), this.pollTimeoutMs);
        });
        return Promise.race([work, timeout]).finally(() => clearTimeout(timer));
    }

    async conflictCount(entry) {
        try {
            const response = await this.bounded(this.request(entry, 'conflicts'));
            return (response.files || []).filter(item => item.status === 'conflict').length;
        } catch {
            return 0;
        }
    }

    async remember(changes) {
        const patches = changes.filter(([pair, patch]) => this.pairs.includes(pair)
            && Object.entries(patch).some(([key, value]) => pair.config[key] !== value));
        if (!patches.length) return true;
        const next = this.store.current.pairs.map(config => {
            const patch = patches.find(([pair]) => pair.config === config)?.[1];
            return patch ? { ...config, ...patch } : config;
        });
        try {
            await this.store.savePairs(next);
        } catch {
            return false;
        }
        this.reconcile();
        return true;
    }

    async stopEverywhere() {
        if (!this.store.current.pairs.some(config => config.run)) return true;
        try {
            await this.store.savePairs(this.store.current.pairs.map(config => ({ ...config, run: config.run ? false : config.run })));
        } catch {
            return false;
        }
        this.reconcile();
        return true;
    }

    async resume() {
        if (this.updating || !this.account || !this.runner || this.resumedKey === this.accountKey || this.notice?.code === 'unavailable'
            || this.pairs.some(pair => pair.state === 'locked')) return;
        const due = [];
        let waiting = false;
        for (const pair of this.pairs) {
            const { run, held, owner, sync_dir: syncDir, mount_point: mountPoint } = pair.config;
            const folder = syncDir || mountPoint;
            if (run !== true || held || owner !== this.account.owner || !folder || this.attempted.has(pair) || pair.state === 'running') continue;
            if (pair.state !== 'stopped' || !await this.inspect(path.join(folder, '.pigcloud')).then(() => true, () => false)) {
                waiting = true;
                continue;
            }
            due.push(pair);
        }
        if (due.length && !await this.unlocked(true)) return;
        if (!waiting) this.resumedKey = this.accountKey;
        for (const pair of due) this.attempted.add(pair);
        if (due.length) await this.launch(due);
    }

    async launch(items) {
        this.notice = null;
        const failures = [];
        for (const item of items) {
            item.state = 'starting';
            item.error = null;
            this.publish();
            try {
                await this.runner.start(item.config);
            } catch (error) {
                item.state = 'failed';
                item.error = publicError(error);
                failures.push({ pairId: item.id, error: item.error });
            }
        }
        await this.refresh();
        for (const item of items) {
            if (item.state !== 'running' && !failures.some(failure => failure.pairId === item.id)) {
                item.error = publicError(new SyncError('unavailable'));
                failures.push({ pairId: item.id, error: item.error });
            }
        }
        if (failures.length) this.notice = { code: 'startFailed', message: 'Some sync folders could not start.', failures };
        this.publish();
        return failures;
    }

    snapshot() {
        const pairs = this.pairs.map(pair => ({
            id: pair.id, remotePath: pair.config.remote_path, mountPoint: pair.config.mount_point,
            state: pair.state, error: pair.error, status: pair.status,
        }));
        let state = this.unsupportedEndpoint ? 'unsupportedEndpoint' : this.runner ? this.account ? 'stopped' : 'notConfigured' : 'noCli';
        for (const pair of pairs) if (STATE_RANK.indexOf(pair.state) > STATE_RANK.indexOf(state)) state = pair.state;
        const result = { revision: this.store.revision, sequence: this.sequence, state,
            notice: this.notice || (this.store.notice ? publicError(new SyncError(this.store.notice)) : null),
            cliAvailable: !!this.cliPath, accountOwner: this.account?.owner || '', pairs,
            hostOnly: this.hostOnly || { otherMounts: 0, stoppableMounts: 0, stoppablePairs: [] } };
        return structuredClone(result);
    }

    publish() {
        this.sequence++;
        const snapshot = this.snapshot();
        for (const listener of this.listeners) {
            try {
                listener(structuredClone(snapshot));
            } catch {
                this.listeners.delete(listener);
            }
        }
    }

    subscribe(callback) {
        if (typeof callback !== 'function') throw new SyncError('invalidArgument');
        this.listeners.add(callback);
        return () => this.listeners.delete(callback);
    }

    status() {
        if (this.statusPending && this.queue === this.statusTail) return this.statusPending;
        this.statusPending = this.enqueue(async () => {
            this.statusPending = null;
            await this.refresh();
            await this.resume();
            return this.snapshot();
        });
        this.statusTail = this.queue;
        return this.statusPending;
    }

    settings() {
        return { revision: this.store.revision,
            pairs: this.pairs.map(pair => ({ id: pair.id, remotePath: pair.config.remote_path, mountPoint: pair.config.mount_point })),
            pollInterval: this.store.current.poll_interval, ...preferences(this.store.current, this.store.platform),
            cliAvailable: !!this.cliPath, cliPath: this.cliPath, accountOwner: this.account?.owner || '' };
    }

    getSettings() {
        return this.enqueue(async () => {
            await this.discover();
            return this.settings();
        });
    }

    saveSettings(settings) {
        return this.enqueue(async () => {
            await this.discover();
            if (settings?.revision !== this.store.revision) throw new SyncError('staleSettings');
            const candidate = this.store.candidate(settings, this.account?.owner || '');
            const removed = this.pairs.filter(pair => !candidate.pairs.some(item => normalizeRemote(item.remote_path) === normalizeRemote(pair.config.remote_path)
                && normalizeLocal(item.mount_point, this.platform) === normalizeLocal(pair.config.mount_point, this.platform)));
            const rollback = await this.applyPreferences(preferences(candidate, this.store.platform), preferences(this.store.current, this.store.platform));
            try {
                await this.store.save(candidate, settings.revision);
            } catch (error) {
                if (typeof rollback === 'function') {
                    try { await rollback(); } catch { this.notice = { code: 'preferencesRollbackFailed', message: 'Settings were not saved, and startup preferences could not be restored.' }; }
                }
                throw error;
            }
            this.reconcile();
            if (removed.length) {
                const failures = await this.stopRemoved(removed);
                this.notice = failures.length ? { code: 'removeStopFailed', message: 'The folder pair was removed, but its sync could not be stopped. Use Stop all to stop it.', failures } : null;
            }
            this.schedule();
            this.publish();
            return this.settings();
        });
    }

    reportAppearance(appearance) {
        return this.enqueue(() => this.store.saveAppearance(appearance));
    }

    setCliPath(executable) {
        return this.enqueue(async () => {
            if (executable !== null) requireString(executable);
            await this.store.save({ ...this.store.current, pc_path: executable }, this.store.revision);
            await this.refresh();
            return this.settings();
        });
    }

    pair(args, optional = false) {
        requireObject(args, ['pairId']);
        if (optional && args.pairId === undefined) return null;
        requireString(args.pairId, { max: 100 });
        const pair = this.pairs.find(item => item.id === args.pairId);
        if (!pair) throw new SyncError('stalePair');
        return pair;
    }

    folderPath(args) {
        return this.enqueue(async () => {
            await this.discover();
            return this.pair(args).config.mount_point;
        });
    }

    start(args = {}) {
        return this.enqueue(async () => {
            await this.discover();
            const pair = this.pair(args, true);
            if (!this.runner) throw new SyncError('noCli');
            this.requireAccount();
            if (!await this.unlocked(true)) throw new SyncError('locked');
            const failures = await this.launch(pair ? [pair] : [...this.pairs]);
            return { ok: failures.length === 0, failures, status: this.snapshot() };
        });
    }

    unlock(args) {
        return this.enqueue(async () => {
            requireObject(args, ['password']);
            requireString(args.password, { max: 4096 });
            await this.discover();
            if (!this.runner) throw new SyncError('noCli');
            this.requireAccount();
            try {
                await this.runner.unlock(args.password);
            } catch {
                throw new SyncError('unlockFailed');
            }
            this.probe = { value: true, at: Date.now() };
            await this.refresh();
            await this.resume();
            return { ok: true };
        });
    }

    pingOutcome(entry) {
        let timer;
        const timeout = new Promise(resolve => {
            timer = setTimeout(() => resolve({ status: 'alive' }), this.stopPingTimeoutMs);
        });
        const ping = this.request(entry, 'ping').then(() => ({ status: 'alive' }), error => ({
            status: error?.code === 'unavailable' ? 'gone' : 'failed', error,
        }));
        return Promise.race([ping, timeout]).finally(() => clearTimeout(timer));
    }

    async stopEntry(entry, deadline) {
        await this.request(entry, 'shutdown');
        for (let attempt = 0; attempt < this.stopAttempts; attempt++) {
            if (Date.now() >= deadline) break;
            await this.wait(this.stopAttemptMs);
            const outcome = await this.pingOutcome(entry);
            if (outcome.status === 'gone') return;
            if (outcome.status === 'failed') throw outcome.error;
        }
        throw new SyncError('daemonFailed');
    }

    async stopRemoved(removed) {
        const failures = [];
        let entries = [];
        try {
            if (this.account) entries = await this.registryReader(this.store.directory);
        } catch (error) {
            failures.push({ pairId: null, error: publicError(error) });
        }
        const deadline = Date.now() + this.stopBudgetMs;
        for (const pair of removed) {
            const entry = findPairEntry(entries, pair.config, this.account, this.platform);
            if (!entry) continue;
            try {
                await this.stopEntry(entry, deadline);
            } catch (error) {
                failures.push({ pairId: null, error: publicError(error) });
            }
        }
        return failures;
    }

    stopAllTargets(entries) {
        if (!this.account) return entries;
        return entries.filter(entry => (!entry.owner || entry.owner === this.account.owner)
            && (!entry.endpoint || canonicalEndpoint(entry.endpoint) === DESKTOP_ENDPOINT));
    }

    stop(args = {}, { all = false, keep = false } = {}) {
        if (keep) this.updating = true;
        return this.enqueue(async () => {
            await this.discover();
            const pair = this.pair(args, true);
            if (pair) this.requireAccount();
            const entries = await this.registryReader(this.store.directory);
            const found = pair ? findPairEntry(entries, pair.config, this.account, this.platform) : null;
            if (pair && !found && entries.some(entry => normalizeRemote(entry.remote_path) === normalizeRemote(pair.config.remote_path))) {
                throw new SyncError('identityMismatch');
            }
            const targets = pair ? found ? [found] : [] : all ? entries : this.stopAllTargets(entries);
            const failures = [];
            const deadline = Date.now() + this.stopBudgetMs;
            for (const entry of targets) {
                try {
                    await this.stopEntry(entry, deadline);
                } catch (error) {
                    const configured = this.pairs.find(item => findPairEntry([entry], item.config, this.account, this.platform));
                    failures.push({ pairId: configured?.id || null, error: publicError(error) });
                }
            }
            const saved = keep || (pair || this.account ? await this.remember((pair ? [pair] : this.pairs).map(item => [item, { run: false }]))
                : await this.stopEverywhere());
            this.notice = failures.length ? { code: 'stopFailed', message: 'Some sync daemons could not stop.', failures }
                : saved ? null : publicError(new SyncError('saveFailed'));
            await this.refresh();
            return { ok: failures.length === 0, stoppedCount: targets.length - failures.length, failures, status: this.snapshot() };
        });
    }

    async entryFor(pair) {
        this.requireAccount();
        const entries = await this.registryReader(this.store.directory);
        const entry = findPairEntry(entries, pair.config, this.account, this.platform);
        if (!entry) throw new SyncError('unavailable');
        return entry;
    }

    readFeed(action, args) {
        return this.enqueue(async () => {
            await this.discover();
            const pair = this.pair(args);
            const entry = await this.entryFor(pair);
            const response = await this.request(entry, action);
            const result = { pairId: pair.id, revision: this.store.revision };
            if (action === 'activity') {
                result.activity = (response.activity || []).map(item => ({
                    path: item.path, direction: item.direction, bytes: item.bytes, timestamp: item.timestamp, error: item.error || '',
                }));
            } else {
                result[action] = (response.files || []).map(item => ({
                    path: item.path, status: item.status, dirty: item.dirty || false, size: item.size || 0,
                    pinned: item.pinned || false, reason: item.reason || '',
                }));
            }
            return result;
        });
    }

    activity(args) { return this.readFeed('activity', args); }
    conflicts(args) { return this.readFeed('conflicts', args); }
    files(args) { return this.readFeed('files', args); }

    mutateDaemon(action, args) {
        return this.enqueue(async () => {
            requireObject(args, action === 'resolve' ? ['pairId', 'path', 'choice'] : action === 'retry' ? ['pairId', 'path']
                : action === 'release' ? ['pairId', 'choice'] : ['pairId']);
            if (action === 'resolve') {
                requireString(args.path);
                if (!['local', 'remote', 'both'].includes(args.choice)) throw new SyncError('invalidArgument');
            } else if (action === 'release') {
                if (!['delete', 'restore'].includes(args.choice)) throw new SyncError('invalidArgument');
            } else if (args.path !== undefined) requireString(args.path, { empty: true });
            await this.discover();
            const pair = this.pair({ pairId: args.pairId });
            const entry = await this.entryFor(pair);
            const fields = {};
            if (args.path) fields.path = args.path;
            if (action === 'resolve') {
                const conflicts = await this.request(entry, 'conflicts');
                if (!conflicts.files?.some(item => item.path === args.path && item.status === 'conflict')) throw new SyncError('stalePair');
                fields.choice = args.choice;
            }
            if (action === 'release') fields.choice = args.choice;
            const response = await this.request(entry, action, fields);
            return { ok: true, pairId: pair.id, retried: response.retried || 0,
                deferredCount: response.deferred_count || 0, nextDueSeconds: response.next_due_seconds || 0 };
        });
    }

    resolve(args) { return this.mutateDaemon('resolve', args); }
    retry(args) { return this.mutateDaemon('retry', args); }
    flush(args) { return this.mutateDaemon('flush', args); }
    release(args) { return this.mutateDaemon('release', args); }
    confirm(args) { return this.mutateDaemon('confirm', args); }

    loginCli({ openVerification, signal, replace = false } = {}) {
        if (this.loginPromise) return this.loginPromise;
        if (typeof openVerification !== 'function') return Promise.reject(new SyncError('invalidArgument'));
        const controller = new AbortController();
        this.loginController = controller;
        const abort = () => controller.abort();
        if (signal?.aborted) abort();
        signal?.addEventListener('abort', abort, { once: true });
        const pending = (async () => {
            const runner = await this.enqueue(async () => {
                await this.discover();
                if (this.unsupportedEndpoint) throw new SyncError('unsupportedEndpoint');
                if (!this.runner) throw new SyncError('noCli');
                return this.runner;
            });
            if (replace === true) await runner.logout({ signal: controller.signal });
            await runner.loginDevice({ openVerification, signal: controller.signal });
            return this.enqueue(async () => {
                await this.refresh();
                this.requireAccount();
                await this.resume();
                return { ok: true, status: this.snapshot() };
            });
        })().finally(() => {
            signal?.removeEventListener('abort', abort);
            this.loginController = null;
            this.loginPromise = null;
        });
        this.loginPromise = pending;
        return pending;
    }

    cancelLoginCli() {
        this.loginController?.abort();
        return { ok: true };
    }

    async dispose() {
        this.closing = true;
        this.cancelLoginCli();
        if (this.loginPromise) await this.loginPromise.catch(() => null);
        clearTimeout(this.timer);
        await this.queue;
        this.listeners.clear();
    }
}
