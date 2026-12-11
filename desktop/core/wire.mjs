export const MOUNT_PROTOCOL = Object.freeze({
    connectTimeoutMs: 5000,
    readTimeoutMs: 10000,
    flushBudgetMs: 30000,
    flushDeadlineMs: 35000,
    flushReadTimeoutMs: 40000,
});

export const WIRE_SCHEMAS = Object.freeze(Object.fromEntries(Object.entries({
    MountInfo: {
        port: 'int', token: 'string', pid: 'int', mount_point: 'string',
        remote_path: 'string', cache_dir: 'string', sync_dir: 'string?',
        mode: 'string', owner: 'string?', endpoint: 'string?', started_at: 'time.Time',
    },
    DaemonRequest: { token: 'string', action: 'string', path: 'string?', choice: 'string?' },
    FileEntry: {
        path: 'string', status: 'string', dirty: 'bool?', size: 'int64?',
        pinned: 'bool?', reason: 'string?',
    },
    ActivityEvent: { path: 'string', direction: 'string', bytes: 'int64', timestamp: 'int64', error: 'string?' },
    DaemonResponse: {
        ok: 'bool', error: 'string?', online: 'bool?', mount_point: 'string?',
        remote_path: 'string?', mode: 'string?', sync_dir: 'string?', cache_used: 'int64?',
        cache_max: 'int64?', pending_count: 'int?', failed_count: 'int?', deferred_count: 'int?',
        next_due_seconds: 'int?', retried: 'int?', failed_download_count: 'int?',
        last_poll: 'string?', uptime: 'string?', watcher_degraded: 'bool?', watcher_error: 'string?', mass_delete_held: 'int?',
        root_lost: 'bool?', auth_refused: 'bool?', hold_error: 'bool?', cleaned: 'int?',
        status_version: 'int?', uploads_in_flight: 'int?', uploads_waiting: 'int?', downloads_pending: 'int?', downloads_in_flight: 'int?',
        conflicts: 'int?', conflicts_queued: 'int?', refused: 'int?', remote_skipped: 'int?', initial_sync: 'bool?',
        offline_reason: 'string?', last_synced_at: 'int64?', batch_done: 'int?', batch_total: 'int?',
        batch_bytes_left: 'int64?',
        files: '[]FileEntry?', activity: '[]ActivityEvent?',
    },
    mountStatusJSON: {
        running: 'bool', stale: 'bool?', mode: 'string', mount_point: 'string',
        remote_path: 'string', sync_dir: 'string?', owner: 'string?', online: 'bool',
        cache_used: 'int64', cache_max: 'int64', pending: 'int', failed: 'int',
        deferred: 'int?', next_due_seconds: 'int?', stalled_downloads: 'int?',
        last_poll: 'string', uptime: 'string',
    },
    mountStatusListJSON: { running: 'bool', mounts: '[]mountStatusJSON' },
}).map(([name, fields]) => [name, Object.freeze(fields)])));

function zeroValue(type) {
    if (type.startsWith('[]')) return [];
    if (type === 'bool') return false;
    if (type === 'int' || type === 'int64') return 0;
    return '';
}

function fieldValue(type, value, label) {
    if (type.startsWith('[]')) {
        if (!Array.isArray(value)) throw new TypeError(`Invalid daemon field: ${label}`);
        return value.map(entry => decodeWire(type.slice(2), entry));
    }
    const valid = type === 'bool' ? typeof value === 'boolean'
        : type === 'int' || type === 'int64' ? Number.isSafeInteger(value)
            : typeof value === 'string';
    if (!valid) throw new TypeError(`Invalid daemon field: ${label}`);
    return value;
}

export function decodeWire(type, value) {
    const schema = WIRE_SCHEMAS[type];
    if (!schema || !value || typeof value !== 'object' || Array.isArray(value)) {
        throw new TypeError('Invalid daemon message');
    }
    const result = {};
    for (const [key, declaration] of Object.entries(schema)) {
        const optional = declaration.endsWith('?');
        const fieldType = optional ? declaration.slice(0, -1) : declaration;
        if (!Object.hasOwn(value, key) && optional) {
            result[key] = zeroValue(fieldType);
        } else if (fieldType.startsWith('[]') && value[key] === null) {
            result[key] = [];
        } else {
            result[key] = fieldValue(fieldType, value[key], `${type}.${key}`);
        }
    }
    return result;
}

export const STATUS_VERSION = 1;
const OFFLINE_REASONS = Object.freeze({
    unreachable: 'unreachable', auth_refused: 'authRefused', folder_missing: 'folderMissing', error: 'error',
});

export function statusDetail(raw) {
    const known = Number.isSafeInteger(raw?.status_version) && raw.status_version >= STATUS_VERSION;
    const count = key => known ? Math.max(0, raw[key] || 0) : null;
    const batching = known && raw.batch_total > 0;
    return {
        uploadsInFlight: count('uploads_in_flight'),
        uploadsWaiting: count('uploads_waiting'),
        uploadsHeld: known ? Math.max(0, (raw.pending_count || 0) - (raw.deferred_count || 0) - (raw.uploads_waiting || 0)) : null,
        downloadsPending: count('downloads_pending'),
        downloadsInFlight: count('downloads_in_flight'),
        conflicts: count('conflicts'),
        conflictsQueued: count('conflicts_queued'),
        refused: count('refused'),
        remoteSkipped: count('remote_skipped'),
        initialSync: known ? raw.initial_sync === true : null,
        offlineReason: !known ? null : raw.online === true ? '' : OFFLINE_REASONS[raw.offline_reason] || 'error',
        lastSyncedAt: known ? Math.max(0, raw.last_synced_at || 0) : null,
        batch: !known ? null : batching ? {
            done: Math.max(0, raw.batch_done || 0), total: raw.batch_total, bytesLeft: Math.max(0, raw.batch_bytes_left || 0),
        } : { done: 0, total: 0, bytesLeft: 0 },
    };
}

export function encodeWire(type, value) {
    const parsed = decodeWire(type, value);
    for (const [key, declaration] of Object.entries(WIRE_SCHEMAS[type])) {
        if (!declaration.endsWith('?')) continue;
        const field = parsed[key];
        if (field === '' || field === false || field === 0 || (Array.isArray(field) && field.length === 0)) delete parsed[key];
    }
    return JSON.stringify(parsed);
}
