import { useCallback, useEffect, useState } from 'react'
import { CheckCircle2, Loader2, MessageCircle, RefreshCw, Unlink } from 'lucide-react'
import { auth } from '../api/client.js'

export default function TelegramAccountControl() {
  const [status, setStatus] = useState(null)
  const [isLoading, setIsLoading] = useState(true)
  const [error, setError] = useState('')
  const [message, setMessage] = useState('')
  const [pendingLink, setPendingLink] = useState('')
  const [busy, setBusy] = useState(false)

  const loadStatus = useCallback(async () => {
    try {
      const currentStatus = await auth.telegramStatus()
      setStatus(currentStatus)
      setError('')
      if (currentStatus.linked) setPendingLink('')
    } catch (loadError) {
      setError(loadError instanceof Error ? loadError.message : 'Could not load Telegram status.')
    } finally {
      setIsLoading(false)
    }
  }, [])

  useEffect(() => {
    const timer = window.setTimeout(loadStatus, 0)
    return () => window.clearTimeout(timer)
  }, [loadStatus])

  useEffect(() => {
    if (!pendingLink) return undefined
    const timer = window.setInterval(loadStatus, 3000)
    return () => window.clearInterval(timer)
  }, [pendingLink, loadStatus])

  const startLink = async () => {
    setBusy(true)
    setError('')
    setMessage('')
    try {
      const challenge = await auth.telegramLinkChallenge()
      setPendingLink(challenge.deep_link)
      setMessage('Open the bot link and press Start to confirm your Telegram account.')
    } catch (linkError) {
      setError(linkError instanceof Error ? linkError.message : 'Could not start Telegram linking.')
    } finally {
      setBusy(false)
    }
  }

  const unlink = async () => {
    setBusy(true)
    setError('')
    setMessage('')
    try {
      await auth.telegramUnlink()
      setPendingLink('')
      await loadStatus()
      setMessage('Telegram was unlinked.')
    } catch (unlinkError) {
      setError(unlinkError instanceof Error ? unlinkError.message : 'Could not unlink Telegram.')
    } finally {
      setBusy(false)
    }
  }

  const setNotifications = async (enabled) => {
    setBusy(true)
    setError('')
    try {
      await auth.telegramNotifications(enabled)
      await loadStatus()
    } catch (updateError) {
      setError(updateError instanceof Error ? updateError.message : 'Could not update notifications.')
    } finally {
      setBusy(false)
    }
  }

  return (
    <details className="telegram-account-control">
      <summary>
        <MessageCircle size={15} />
        Telegram
        {status?.linked && <CheckCircle2 size={14} className="telegram-linked-icon" />}
      </summary>
      <div className="telegram-account-panel">
        <strong>Telegram account</strong>
        {isLoading ? (
          <p role="status"><Loader2 size={14} className="telegram-spinner" /> Loading status…</p>
        ) : status && !status.enabled ? (
          <>
            <p>Telegram connection is not set up on this server yet.</p>
            <p>Ask the server administrator to configure:</p>
            <ul className="telegram-setup-list">
              {(status.missing_configuration || [
                'TELEGRAM_BOT_TOKEN',
                'TELEGRAM_BOT_USERNAME',
                'TELEGRAM_WEBHOOK_SECRET',
              ]).map((setting) => <li key={setting}><code>{setting}</code></li>)}
            </ul>
            <p>After configuration, restart the backend and refresh this status to connect.</p>
            <button
              type="button"
              className="telegram-secondary-button"
              disabled={isLoading}
              onClick={loadStatus}
            >
              <RefreshCw size={14} /> Refresh status
            </button>
          </>
        ) : status?.linked ? (
          <>
            <p className="telegram-linked-status">Telegram identity verified</p>
            <label className="telegram-notification-toggle">
              <input
                type="checkbox"
                checked={status.notifications_enabled}
                disabled={busy}
                onChange={(event) => setNotifications(event.currentTarget.checked)}
              />
              Send scan status notifications to Telegram
            </label>
            <button type="button" className="telegram-secondary-button" disabled={busy} onClick={unlink}>
              <Unlink size={14} /> Unlink Telegram
            </button>
          </>
        ) : status ? (
          <>
            <p>Optional. Linking enables bot-based scan scheduling. Existing account access remains unchanged.</p>
            <button type="button" className="telegram-primary-button" disabled={busy} onClick={startLink}>
              {busy ? <Loader2 size={14} className="telegram-spinner" /> : <MessageCircle size={14} />}
              Link Telegram
            </button>
            {pendingLink && (
              <a className="telegram-open-link" href={pendingLink} target="_blank" rel="noreferrer">
                Open Telegram bot
              </a>
            )}
          </>
        ) : (
          <p role="alert">Could not load Telegram account status.</p>
        )}
        {message && <p className="telegram-feedback" role="status">{message}</p>}
        {error && <p className="telegram-error" role="alert">{error}</p>}
      </div>
    </details>
  )
}
