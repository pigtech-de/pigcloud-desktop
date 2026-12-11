import {readFile} from 'node:fs/promises';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {CLOUD_ORIGIN, CLOUD_URL, SYNC_SETTINGS_URL, OFFLINE_URL, RELEASE_URL, ACCOUNT_URL, CHANGE_CHANNEL, isTrustedUrl, cloudNavigation, externalUrl, bundlePath, allowsPermission, deviceVerificationUrl} from './host-policy.mjs';
import {registerSyncIpc, pageSnapshot} from './host-ipc.mjs';
import {createStartup} from './host-startup.mjs';
import {createDesktopLogin} from './host-auth.mjs';
import {nativeStrings, trayMenu, traySummary, trayState, statusBitmap, trayImageName} from './host-tray.mjs';
import {createDiagnostics} from './diagnostics.mjs';
import {queueEngine} from './host-ready.mjs';
import {createUpdates, stopSyncForUpdate, syncBusy, STOP_DEADLINE} from './host-updates.mjs';
import {configDirectory, readAppearance} from './core/config.mjs';
import {attentionCount, badgeLabel, dockMenuTemplate, jumpAction, jumpListTemplate, overlayBitmap,
    paintFor, progressValue, windowIconName, anyRunning, shellMenuKey, systemUsesDark, OVERLAY_SIZE} from './host-appearance.mjs';

const directory = fileURLToPath(new URL('.', import.meta.url));
const RECONNECT_DELAYS = [5000, 10000, 20000, 30000];
const RECONNECT_STABLE = 120000;
const RECONNECT_MAX = 300000;
const RECONNECT_QUIET = 60000;
const REACHABILITY_URL = new URL('/robots.txt', CLOUD_ORIGIN).href;
const CSP = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'none'; object-src 'none'; frame-src 'none'; base-uri 'none'; form-action 'none'";

export async function createDesktopHost(electron, createEngine, {offline = false, hidden = false, directory: root = directory, updater = null, settingsDirectory = configDirectory(), platform = process.platform} = {}) {
    const {app, BrowserWindow, Tray, Menu, nativeImage, session, ipcMain, protocol, dialog, shell} = electron;
    const nativeTheme = electron.nativeTheme || {shouldUseDarkColors: false, on: () => {}, removeListener: () => {}};
    let onThemeChange = null;
    protocol.registerSchemesAsPrivileged([{scheme: 'pigcloud-app', privileges: {standard: true, secure: true, supportFetchAPI: true}}]);
    if (!app.requestSingleInstanceLock()) {
        app.quit();
        return null;
    }
    let window;
    let tray;
    let closing = false;
    let stopped = false;
    let remoteAttempt = 0;
    let deadline;
    let removeIpc;
    let unsubscribe;
    let login;
    let settings = {minimizeToTray: false};
    let engine;
    let shutdown;
    let cliLogin;
    let cliLoginAbort;
    let trayIcon;
    let lastStatus;
    let rendererFailures = 0;
    let reconnecting = false;
    let reconnectAttempts = 0;
    let returnFailures = 0;
    let reconnectTimer;
    let stableTimer;
    let lastInput = 0;
    let engineFailed = false;
    const show = () => {
        if (!window || window.isDestroyed()) return;
        if (window.isMinimized()) window.restore();
        window.show();
        window.focus();
    };
    let runJump = () => show();
    app.on('second-instance', (_event, argv) => runJump(jumpAction(argv || [])));
    app.on('activate', show);
    app.setAppUserModelId('de.pigcloud.desktop');
    await app.whenReady();
    const t = nativeStrings(JSON.parse(await readFile(join(root, 'bundle', 'translations.json'), 'utf8')), app.getLocale());
    const diagnostics = createDiagnostics(app.getPath('userData'));
    const partition = session.fromPartition('persist:pigcloud');
    const manifest = JSON.parse(await readFile(join(root, 'bundle', 'manifest.json'), 'utf8'));
    const serve = async request => {
        const path = bundlePath(request.url);
        if (request.method !== 'GET' || !path || !Object.hasOwn(manifest, path)) return new Response(null, {status: 404});
        try {
            const bytes = await readFile(join(root, 'bundle', path));
            return new Response(bytes, {headers: {
                'Content-Type': manifest[path], 'Content-Security-Policy': CSP,
                'X-Content-Type-Options': 'nosniff', 'Cache-Control': 'no-store',
            }});
        } catch {
            return new Response(null, {status: 404});
        }
    };
    partition.protocol.handle('pigcloud-app', serve);
    const startup = createStartup({app});
    await startup.initialize();
    const supervisor = createEngine({
        bundledCliPath: app.isPackaged
            ? join(process.resourcesPath, platform === 'win32' ? 'pc.exe' : 'pc')
            : join(root, 'resources', platform === 'win32' ? 'pc.exe' : 'pc'),
        applyPreferences: next => startup.applyPreferences(next),
    });
    engine = queueEngine(supervisor);
    let appearance = await readAppearance({directory: settingsDirectory});
    let systemDarkSeen = Boolean(nativeTheme.shouldUseDarkColors);
    const systemDark = () => {
        systemDarkSeen = systemUsesDark(nativeTheme, platform, systemDarkSeen);
        return systemDarkSeen;
    };
    const setThemeSource = source => {
        systemDark();
        if (electron.nativeTheme) nativeTheme.themeSource = source;
    };
    let paint = paintFor(appearance, systemDark());
    const themedIcon = () => {
        const image = nativeImage.createFromPath(join(root, 'bundle', windowIconName(appearance)));
        return image.isEmpty() ? nativeImage.createFromPath(join(root, 'bundle', 'icon.png')) : image;
    };
    setThemeSource(paint.themeSource);
    window = new BrowserWindow({
        width: 1200, height: 850, minWidth: 420, minHeight: 560, show: false,
        title: 'PigCloud', icon: themedIcon(),
        backgroundColor: paint.background, autoHideMenuBar: true,
        webPreferences: {
            preload: join(root, 'preload.cjs'), partition: 'persist:pigcloud',
            sandbox: true, contextIsolation: true, nodeIntegration: false,
            nodeIntegrationInWorker: false, nodeIntegrationInSubFrames: false,
            webSecurity: true, allowRunningInsecureContent: false, webviewTag: false,
            devTools: !app.isPackaged,
        },
    });
    window.webContents.setUserAgent(`${window.webContents.getUserAgent()} PigCloudDesktop`);
    partition.setPermissionRequestHandler((contents, permission, callback, details) => {
        callback(allowsPermission(contents, window.webContents, permission, details));
    });
    partition.setPermissionCheckHandler((contents, permission, _origin, details) =>
        allowsPermission(contents, window.webContents, permission, details));
    window.webContents.on('will-attach-webview', event => event.preventDefault());
    const browse = value => {
        const url = externalUrl(value);
        if (url) shell.openExternal(url).catch(() => {});
    };
    window.webContents.setWindowOpenHandler(({url}) => {
        const internal = cloudNavigation(url);
        if (internal) window.loadURL(internal).catch(() => fallback());
        else browse(url);
        return {action: 'deny'};
    });
    const guardNavigation = event => {
        const url = event.url;
        if (!event.isMainFrame) return;
        if (isTrustedUrl(url)) return;
        event.preventDefault();
        const internal = cloudNavigation(url);
        if (internal) window.loadURL(internal).catch(() => fallback());
        else browse(url);
    };
    window.webContents.on('will-navigate', guardNavigation);
    window.webContents.on('will-redirect', guardNavigation);
    partition.on('will-download', (event, item, contents) => {
        if (contents !== window.webContents || !isTrustedUrl(contents.mainFrame.url)) {
            event.preventDefault();
            return;
        }
        item.setSaveDialogOptions({title: t('desktopNativeSaveDownload')});
    });
    const fallback = async () => {
        clearTimeout(deadline);
        clearTimeout(stableTimer);
        remoteAttempt++;
        if (closing || window.isDestroyed() || window.webContents.getURL().startsWith('pigcloud-app:')) return;
        try {
            await window.loadURL(OFFLINE_URL);
            reconnecting = true;
            scheduleReconnect();
        } catch {
            if (!closing) dialog.showErrorBox(t('desktopNativeBootTitle'), t('desktopNativeBundleError'));
        }
    };
    const reconnectAllowed = () => reconnecting && !closing && !window.isDestroyed() && window.isVisible()
        && !window.isMinimized() && window.webContents.getURL().startsWith('pigcloud-app:');
    const reachable = async () => {
        if (electron.net?.isOnline?.() === false) return false;
        try {
            const response = await partition.fetch(REACHABILITY_URL, {method: 'HEAD', cache: 'no-store', signal: AbortSignal.timeout(10000)});
            return response.ok && new URL(response.url).origin === CLOUD_ORIGIN;
        } catch {
            return false;
        }
    };
    const quietIn = () => {
        if (cliLogin || removeIpc?.pickerOpen?.()) return RECONNECT_DELAYS[0];
        return Math.max(0, lastInput + RECONNECT_QUIET - Date.now());
    };
    const reconnect = async () => {
        if (!reconnectAllowed()) return;
        if (quietIn() > 0) return scheduleReconnect(quietIn());
        reconnectAttempts++;
        if (!await reachable() || !reconnectAllowed()) return scheduleReconnect();
        if (quietIn() > 0) return scheduleReconnect(quietIn());
        returnFailures++;
        if (!(await openCloud()).success) scheduleReconnect();
    };
    const nextDelay = () => returnFailures
        ? Math.min(RECONNECT_DELAYS.at(-1) * 2 ** (returnFailures - 1), RECONNECT_MAX)
        : RECONNECT_DELAYS[Math.min(reconnectAttempts, RECONNECT_DELAYS.length - 1)];
    function scheduleReconnect(delay = nextDelay()) {
        clearTimeout(reconnectTimer);
        if (!reconnectAllowed()) return;
        reconnectTimer = setTimeout(() => reconnect().catch(() => {}), delay);
        reconnectTimer.unref?.();
    }
    window.webContents.on('input-event', (_event, input) => {
        if (!['mouseMove', 'mouseEnter', 'mouseLeave'].includes(input?.type)
            && window.webContents.getURL().startsWith('pigcloud-app:')) lastInput = Date.now();
    });
    function openCloud() {
        return loadRemote(CLOUD_URL);
    }
    async function loadRemote(url) {
        const attempt = ++remoteAttempt;
        clearTimeout(deadline);
        deadline = setTimeout(() => {
            if (remoteAttempt === attempt) fallback().catch(() => {});
        }, 15000);
        try {
            await window.loadURL(url);
            if (remoteAttempt === attempt) clearTimeout(deadline);
            return {success: true};
        } catch {
            if (remoteAttempt === attempt) await fallback();
            return {success: false};
        }
    }
    window.webContents.on('did-fail-load', (_event, code, _description, url, mainFrame) => {
        if (mainFrame && code !== -3 && cloudNavigation(url)) fallback().catch(() => {});
    });
    window.webContents.on('did-finish-load', () => {
        if (!cloudNavigation(window.webContents.getURL())) return;
        rendererFailures = 0;
        reconnecting = false;
        clearTimeout(reconnectTimer);
        clearTimeout(stableTimer);
        stableTimer = setTimeout(() => {reconnectAttempts = 0; returnFailures = 0;}, RECONNECT_STABLE);
        stableTimer.unref?.();
    });
    window.on('show', () => scheduleReconnect());
    window.on('restore', () => scheduleReconnect());
    window.webContents.on('did-navigate', (_event, url, code) => {
        if (code >= 500 && cloudNavigation(url)) fallback().catch(() => {});
    });
    const offerRendererRestart = () => {
        try {
            dialog.showMessageBox(window, {
                type: 'error', title: t('desktopNativeBootTitle'), message: t('desktopNativeRendererError'),
                buttons: [t('desktopNativeRestart'), t('desktopNativeQuit')], defaultId: 0, cancelId: 1,
            }).then(({response}) => {
                if (response === 0) app.relaunch();
                app.quit();
            }).catch(() => app.quit());
        } catch {
            app.quit();
        }
    };
    window.webContents.on('render-process-gone', () => {
        if (closing) return;
        diagnostics.record('renderer_gone').catch(() => {});
        rendererFailures++;
        if (rendererFailures > 2) {
            offerRendererRestart();
            return;
        }
        window.loadURL(OFFLINE_URL).catch(() => {
            diagnostics.record('renderer_reload_failed').catch(() => {});
            offerRendererRestart();
        });
    });
    const broadcast = value => {
        if (!window.isDestroyed() && isTrustedUrl(window.webContents.mainFrame.url)) {
            window.webContents.send(CHANGE_CHANNEL, pageSnapshot(value));
        }
    };
    login = createDesktopLogin({session: partition, openExternal: url => shell.openExternal(url), onComplete: openCloud,
        onState: state => broadcast({loginState: state})});
    const cancelLoginCli = () => {
        cliLoginAbort?.abort();
        return {ok: true};
    };
    const loginCli = ({replace = false} = {}) => {
        if (cliLogin) return cliLogin;
        cliLoginAbort = new AbortController();
        cliLogin = engine.loginCli({replace: replace === true, signal: cliLoginAbort.signal, openVerification: async verification => {
            const url = deviceVerificationUrl(verification);
            if (!url) throw new Error('Invalid local sync sign-in destination.');
            if (closing || cliLoginAbort.signal.aborted) throw new Error('Local sync sign-in was cancelled.');
            await shell.openExternal(url);
            dialog.showMessageBox(window, {
                type: 'info', title: t('desktopNativeConnectTitle'),
                message: t('desktopNativeSignInCode', {code: verification.userCode}),
                detail: t('desktopNativeConnectDetail'),
                buttons: [t('desktopNativeOk')],
            }).catch(() => {});
        }}).finally(() => {cliLogin = null; cliLoginAbort = null;});
        return cliLogin;
    };
    const updates = createUpdates({
        updater, currentVersion: app.getVersion?.() || '0.0.0', packaged: app.isPackaged,
        busy: () => syncBusy(lastStatus),
        record: name => diagnostics.record(name),
        stopDeadline: () => STOP_DEADLINE * Math.max(1, lastStatus?.pairs?.length || 0),
        stop: () => stopSyncForUpdate({available: () => !engineFailed, stop: () => engine.stop({}, {all: true, keep: true}),
            liveMounts: () => supervisor.liveMountCount?.() ?? 1}),
        shutdown: async () => {
            if (!shutdown) shutdown = dispose().catch(() => diagnostics.record('shutdown_failed'));
            await shutdown;
        },
        onChange: value => {
            broadcast(lastStatus ? {...lastStatus, updates: value} : {updates: value});
            if (lastStatus) refreshTray(lastStatus);
        },
    });
    removeIpc = registerSyncIpc({ipcMain, contents: () => window.webContents, engine, dialog, updates,
        window: () => window, reportAppearance: value => applyAppearance(value),
        currentAppearance: () => appearance, capabilities: () => ({
            host: 'electron', pairs: true, tray: Boolean(tray) || platform === 'linux', autostart: app.isPackaged,
            folderPicker: true, cameraRoll: false, wifiOnly: false, flush: true,
            cliPicker: true, login: true, loginCli: true, updates: true, appearance: true,
        }), openCloud, openUpdates: () => shell.openExternal(RELEASE_URL),
        openAccountSettings: () => shell.openExternal(ACCOUNT_URL), login: async () => {
            const result = await login.login();
            dialog.showMessageBox(window, {
                type: 'info', title: t('desktopNativeSignInTitle'),
                message: t('desktopNativeSignInCode', {code: result.verificationCode}),
                detail: t('desktopNativeSignInDetail'),
                buttons: [t('desktopNativeOk')],
            }).catch(() => {});
            return result;
        }, loginCli, cancelLoginCli, shell, t});
    const openSync = () => loadRemote(SYNC_SETTINGS_URL).then(show);
    const nativeAction = action => action().catch(() => {
        diagnostics.record('native_action_failed').catch(() => {});
        openSync().catch(() => {}).then(() => dialog.showErrorBox(t('desktopNativeBootTitle'), t('desktopNativeActionError')));
    });
    const trayActions = {
        open: show, settings: () => nativeAction(openSync), quit: () => app.quit(),
        install: () => nativeAction(() => updates.install()),
        start: pairId => nativeAction(async () => {
            const state = pairId ? lastStatus?.pairs.find(pair => pair.id === pairId)?.state : lastStatus?.state;
            if (['locked', 'noCli', 'notConfigured', 'unsupportedEndpoint'].includes(state)) return openSync();
            const result = await engine.start(pairId ? {pairId} : {});
            if (result.ok === false) await openSync();
        }),
        stop: pairId => nativeAction(async () => {
            const result = await engine.stop(pairId ? {pairId} : {});
            if (result.ok === false) await openSync();
        }),
        folder: pairId => nativeAction(async () => {
            const path = await engine.folderPath({pairId});
            if (await shell.openPath(path)) throw new Error('folder_open_failed');
        }),
    };
    runJump = action => {
        if (action === 'sync') return trayActions.settings();
        if (action === 'toggle' && !engineFailed) return anyRunning(lastStatus) ? trayActions.stop() : trayActions.start();
        if (action === 'cloud') return nativeAction(async () => {await openCloud(); show();});
        return show();
    };
    const isTemplate = platform === 'darwin';
    let trayIconVersion = 0;
    const loadTrayIcon = () => {
        trayIconVersion++;
        const name = trayImageName(platform, systemDark());
        const image = nativeImage.createFromPath(join(root, 'bundle', name));
        if (image.isEmpty()) throw new Error('tray_unavailable');
        if (isTemplate) image.setTemplateImage(true);
        return image;
    };
    const badgedTrayIcon = state => {
        const {width, height} = trayIcon.getSize();
        const factors = trayIcon.getScaleFactors?.() ?? [1];
        const badged = nativeImage.createEmpty();
        for (const scaleFactor of factors) {
            const deviceWidth = Math.round(width * scaleFactor);
            const deviceHeight = Math.round(height * scaleFactor);
            const buffer = statusBitmap(
                trayIcon.toBitmap({scaleFactor}), deviceWidth, deviceHeight, state,
                {template: isTemplate, scale: Math.max(1, Math.round(scaleFactor))});
            badged.addRepresentation({scaleFactor, width: deviceWidth, height: deviceHeight, buffer});
        }
        if (isTemplate) badged.setTemplateImage(true);
        return badged;
    };
    let shellMenuShown = null;
    const refreshShell = state => {
        const waiting = attentionCount(state);
        try {
            window.setProgressBar?.(progressValue(state));
            window.setOverlayIcon?.(waiting > 0
                ? nativeImage.createFromBitmap(overlayBitmap(), {width: OVERLAY_SIZE, height: OVERLAY_SIZE})
                : null, badgeLabel(waiting, t));
            app.dock?.setBadge?.(waiting > 0 ? badgeLabel(waiting, t) : '');
            const menuKey = shellMenuKey(state, t);
            if (menuKey !== shellMenuShown) {
                app.setJumpList?.(jumpListTemplate(state, t, process.execPath));
                if (app.dock) app.dock.setMenu?.(Menu.buildFromTemplate(dockMenuTemplate(state, t, runJump)));
                shellMenuShown = menuKey;
            }
        } catch {
            diagnostics.record('native_action_failed').catch(() => {});
        }
    };
    let trayShown = {};
    const refreshTray = state => {
        lastStatus = state;
        refreshShell(state);
        if (!tray) return;
        try {
            const summary = traySummary(state, t).slice(0, 127);
            const template = trayMenu({...state, updates: updates.snapshot()}, t, trayActions);
            const menuKey = JSON.stringify([(state.pairs || []).map(pair => pair.id), template.map(({label, enabled, submenu}) => [label, enabled, submenu?.map(item => [item.label, item.enabled])])]);
            if (summary !== trayShown.summary) tray.setToolTip(summary);
            if (menuKey !== trayShown.menuKey) tray.setContextMenu(Menu.buildFromTemplate(template));
            const badge = trayState(state);
            if (trayIconVersion !== trayShown.icon || badge !== trayShown.state) tray.setImage(badgedTrayIcon(badge));
            trayShown = {summary, menuKey, icon: trayIconVersion, state: badge};
        } catch {
            tray?.destroy();
            tray = null;
            if (!hidden) show();
        }
    };
    const applyAppearance = async next => {
        const resolved = await engine.reportAppearance(next);
        appearance = resolved;
        paint = paintFor(resolved, systemDark());
        setThemeSource(paint.themeSource);
        if (!window.isDestroyed()) {
            window.setBackgroundColor?.(paint.background);
            window.setIcon?.(themedIcon());
        }
        return {applied: paint.base};
    };
    let settingsRevision = null;
    unsubscribe = engine.subscribe(state => {
        broadcast({...state, updates: updates.snapshot()});
        refreshTray(state);
        updates.settle();
        if (state.revision === settingsRevision) return;
        settingsRevision = state.revision;
        engine.getSettings().then(value => {
            settings = value;
            updates.setPrerelease(value.allowPrerelease);
        }).catch(() => { settingsRevision = null; });
    });
    try {
        trayIcon = loadTrayIcon();
        tray = new Tray(trayIcon);
        refreshTray({state: 'starting', pairs: []});
        tray?.on('click', show);
        onThemeChange = () => {
            if (!tray) return;
            try {
                trayIcon = loadTrayIcon();
                refreshTray(lastStatus);
            } catch {
                return;
            }
        };
        nativeTheme.on('updated', onThemeChange);
    } catch {
        tray?.destroy();
        tray = null;
    }
    const canHide = () => Boolean(tray) && platform !== 'linux';
    window.on('close', event => {
        if (closing || !settings.minimizeToTray) return;
        if (platform === 'linux') {
            event.preventDefault();
            window.minimize();
        } else if (canHide()) {
            event.preventDefault();
            window.hide();
        }
    });
    window.on('closed', () => {
        if (!closing) app.quit();
    });
    async function dispose() {
        if (closing) return;
        closing = true;
        clearTimeout(deadline);
        clearTimeout(reconnectTimer);
        clearTimeout(stableTimer);
        login.dispose();
        cancelLoginCli();
        updates.dispose();
        removeIpc();
        unsubscribe();
        if (onThemeChange) nativeTheme.removeListener?.('updated', onThemeChange);
        try {
            await engine.dispose();
        } finally {
            tray?.destroy();
            partition.protocol.unhandle('pigcloud-app');
            stopped = true;
        }
    }
    app.on('before-quit', event => {
        if (stopped) return;
        event.preventDefault();
        if (!shutdown) shutdown = dispose().catch(() => diagnostics.record('shutdown_failed')).finally(() => app.quit());
    });
    try {
        if (offline) await window.loadURL(OFFLINE_URL);
        else await openCloud();
    } catch (error) {
        await dispose();
        throw error;
    }
    const minimized = process.argv.includes('--minimized');
    if (!hidden && minimized && platform === 'linux') {
        window.showInactive();
        window.minimize();
    } else if (!hidden && !(minimized && canHide())) {
        show();
    }
    updates.start();
    const ready = engine.initialize().then(async snapshot => {
        if (closing) return false;
        settings = await engine.getSettings();
        if (closing) return false;
        updates.setPrerelease(settings.allowPrerelease);
        refreshTray(snapshot || await engine.status());
        return true;
    }).catch(async error => {
        if (closing) return false;
        engineFailed = true;
        await diagnostics.record('startup_failed', error?.code);
        if (closing) return false;
        const unavailable = {state: 'unavailable', pairs: []};
        broadcast({...unavailable, updates: updates.snapshot()});
        refreshTray(unavailable);
        return false;
    });
    return {window, engine, updates, openCloud, dispose, serve, ready};
}
