import { createApp } from 'vue'
import { createPinia } from 'pinia'
import router from './router'
import App from './App.vue'
import { debugCollector } from './debug/collector'
import 'element-plus/dist/index.css'
// Element Plus: 暗色主题变量（全局需要）
import 'element-plus/theme-chalk/dark/css-vars.css'
import './style.css'
import { ElLoading } from 'element-plus'

let bootFinished = false
let bootErrorOverlay: HTMLDivElement | null = null
let assetReloadScheduled = false

const ASSET_RELOAD_STORAGE_KEY = 'vohive:asset-reload-at'
const ASSET_RELOAD_QUERY_KEY = '__asset_reload'
const ASSET_RELOAD_COOLDOWN_MS = 60_000

function escapeHtml(text: string) {
  return text
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;')
}

function toErrorText(err: unknown) {
  if (err instanceof Error) {
    return `${err.name}: ${err.message}\n\n${err.stack || ''}`
  }
  if (typeof err === 'string') return err
  try {
    return JSON.stringify(err, null, 2)
  } catch {
    return String(err)
  }
}

function isChunkLoadLikeError(err: unknown) {
  const msg = (err instanceof Error ? err.message : typeof err === 'string' ? err : '') || ''
  return /Loading chunk|ChunkLoadError|dynamically imported module|Importing a module script failed|Failed to fetch dynamically imported module/i.test(
    msg
  )
}

function isScriptLoadErrorEvent(e: Event) {
  const t = e.target
  return t instanceof HTMLScriptElement && !!t.src
}

// A page left open across a backend upgrade still owns the previous build's
// entry module. Its next lazy route import therefore requests an immutable
// hashed chunk that no longer exists. Reload the HTML once with a cache-busting
// query; throttle recovery so a genuinely broken deployment cannot loop.
function recoverFromStaleAsset() {
  if (assetReloadScheduled) return true

  const now = Date.now()
  let lastReload = 0
  try {
    lastReload = Number(sessionStorage.getItem(ASSET_RELOAD_STORAGE_KEY) || 0)
  } catch {
    // Restricted browsing contexts may disable sessionStorage; the URL marker
    // below still provides one-shot loop protection.
  }

  const nextURL = new URL(window.location.href)
  const queryReload = Number(nextURL.searchParams.get(ASSET_RELOAD_QUERY_KEY) || 0)
  if (now - Math.max(lastReload, queryReload) < ASSET_RELOAD_COOLDOWN_MS) {
    return false
  }

  try {
    sessionStorage.setItem(ASSET_RELOAD_STORAGE_KEY, String(now))
  } catch {
    // URL marker is the fallback.
  }
  nextURL.searchParams.set(ASSET_RELOAD_QUERY_KEY, String(now))
  assetReloadScheduled = true
  window.location.replace(nextURL.toString())
  return true
}

function clearAssetReloadQuery() {
  try {
    const currentURL = new URL(window.location.href)
    if (!currentURL.searchParams.has(ASSET_RELOAD_QUERY_KEY)) return
    currentURL.searchParams.delete(ASSET_RELOAD_QUERY_KEY)
    window.history.replaceState(window.history.state, '', currentURL.toString())
  } catch {
    // URL cleanup is cosmetic; recovery already succeeded.
  }
}

function showBootError(err: unknown, opts: { force?: boolean } = {}) {
  if (bootFinished && !opts.force) return
  try {
    debugCollector.recordJsError(err, 'boot')
    const text = toErrorText(err)

    if (!bootErrorOverlay) {
      const el = document.createElement('div')
      el.style.position = 'fixed'
      el.style.inset = '0'
      el.style.zIndex = '99999'
      el.style.background = 'rgba(15, 23, 42, 0.92)'
      el.style.color = '#e2e8f0'
      el.style.padding = '24px'
      el.style.fontFamily =
        'ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", "Courier New", monospace'
      el.style.overflow = 'auto'
      el.innerHTML = `<div style="max-width: 980px; margin: 0 auto;">
  <div style="display:flex; align-items:center; justify-content:space-between; gap:12px; margin-bottom: 12px;">
    <div style="font-weight: 800; font-size: 18px;">前端异常（Boot Error）</div>
    <div style="display:flex; gap:10px;">
      <button data-action="continue" style="cursor:pointer; border:1px solid rgba(148,163,184,0.25); background: rgba(2, 6, 23, 0.25); color:#e2e8f0; padding:8px 12px; border-radius:10px;">继续使用</button>
      <button data-action="reload" style="cursor:pointer; border:1px solid rgba(148,163,184,0.25); background: rgba(79, 70, 229, 0.25); color:#e2e8f0; padding:8px 12px; border-radius:10px;">刷新页面</button>
    </div>
  </div>
  <div style="opacity: 0.8; margin-bottom: 14px;">建议先尝试刷新；如果仍失败，请把下面内容截图发我（用于定位原因）</div>
  <pre data-role="error-text" style="white-space: pre-wrap; background: rgba(2, 6, 23, 0.6); padding: 16px; border-radius: 12px; border: 1px solid rgba(148,163,184,0.25);"></pre>
</div>`
      el.addEventListener('click', (ev) => {
        const target = ev.target as HTMLElement | null
        const action = target?.getAttribute?.('data-action')
        if (action === 'continue') {
          el.remove()
          bootErrorOverlay = null
        } else if (action === 'reload') {
          window.location.reload()
        }
      })
      bootErrorOverlay = el
      document.body.appendChild(el)
    }

    const pre = bootErrorOverlay.querySelector('pre[data-role="error-text"]') as HTMLPreElement | null
    if (pre) pre.innerHTML = escapeHtml(text)
  } catch {
    // Avoid recursive boot error crashes if overlay rendering itself fails.
  }
}

window.addEventListener('error', (e) => {
  const ev = e as ErrorEvent
  debugCollector.recordJsError(ev.error || ev.message, 'window.error')
  if (isScriptLoadErrorEvent(e)) {
    const t = e.target as HTMLScriptElement
    if (recoverFromStaleAsset()) return
    showBootError(`脚本加载失败：${String(t?.src || '')}`, { force: true })
    return
  }
  const chunkLoadError = isChunkLoadLikeError(ev.error || ev.message)
  if (chunkLoadError && recoverFromStaleAsset()) return
  if (!bootFinished || chunkLoadError) {
    showBootError(ev.error || ev.message, { force: chunkLoadError })
  }
})

window.addEventListener('unhandledrejection', (e) => {
  const ev = e as PromiseRejectionEvent
  debugCollector.recordJsError(ev.reason, 'unhandledrejection')
  const chunkLoadError = isChunkLoadLikeError(ev.reason)
  if (chunkLoadError && recoverFromStaleAsset()) return
  if (!bootFinished || chunkLoadError) {
    showBootError(ev.reason, { force: chunkLoadError })
  }
})

function loadFonts() {
  import('vfonts/FiraSans.css')
  import('vfonts/FiraCode.css')
}

const app = createApp(App)

app.config.errorHandler = (err) => {
  debugCollector.recordJsError(err, 'vue.errorHandler')
  const chunkLoadError = isChunkLoadLikeError(err)
  if (chunkLoadError && recoverFromStaleAsset()) return
  if (!bootFinished || chunkLoadError) {
    showBootError(err, { force: chunkLoadError })
  }
}

app.use(createPinia())
app.use(router)
app.use(ElLoading)

router.onError((err) => {
  if (isChunkLoadLikeError(err) && recoverFromStaleAsset()) return
  showBootError(err, { force: true })
})

app.mount('#app')
bootFinished = true
setTimeout(clearAssetReloadQuery, ASSET_RELOAD_COOLDOWN_MS)

if ('requestIdleCallback' in window) {
  const win = window as Window & { requestIdleCallback?: (cb: () => void, opts?: { timeout?: number }) => number }
  win.requestIdleCallback?.(loadFonts, { timeout: 2000 })
} else {
  setTimeout(loadFonts, 0)
}
