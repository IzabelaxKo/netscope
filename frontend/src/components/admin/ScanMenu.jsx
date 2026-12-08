import { useEffect, useRef, useState } from 'react'
import { createPortal } from 'react-dom'
import { ChevronDown, Lock, Radar } from 'lucide-react'
import { SCAN_CATALOG } from '../../constants/scans.js'

const MENU_WIDTH = 268
const VIEWPORT_MARGIN = 8
const MAX_MENU_HEIGHT = 560

export default function ScanMenu({ asset, needsAuth = false, onRunScan }) {
  const [isOpen, setIsOpen] = useState(false)
  const [position, setPosition] = useState(null)
  const triggerRef = useRef(null)
  const menuRef = useRef(null)

  const openMenu = () => {
    const trigger = triggerRef.current
    if (!trigger) return

    const rect = trigger.getBoundingClientRect()
    const menuWidth = Math.min(MENU_WIDTH, window.innerWidth - VIEWPORT_MARGIN * 2)
    const left = Math.min(
      Math.max(VIEWPORT_MARGIN, rect.right - menuWidth),
      window.innerWidth - menuWidth - VIEWPORT_MARGIN
    )
    const estimatedHeight = Math.min(SCAN_CATALOG.length * 70 + 80, MAX_MENU_HEIGHT)
    const spaceBelow = window.innerHeight - rect.bottom
    const openAbove = spaceBelow < estimatedHeight && rect.top > spaceBelow

    setPosition({
      left,
      width: menuWidth,
      ...(openAbove
        ? { bottom: window.innerHeight - rect.top + 6 }
        : { top: rect.bottom + 6 }),
    })
    setIsOpen(true)
  }

  useEffect(() => {
    if (!isOpen) return

    const handlePointerDown = (event) => {
      if (menuRef.current?.contains(event.target) || triggerRef.current?.contains(event.target)) {
        return
      }
      setIsOpen(false)
    }
    const handleKeyDown = (event) => {
      if (event.key === 'Escape') {
        setIsOpen(false)
        triggerRef.current?.focus()
      }
    }
    const handleScroll = (event) => {
      if (menuRef.current && event.target instanceof Node && menuRef.current.contains(event.target)) {
        return
      }
      setIsOpen(false)
    }
    const closeMenu = () => setIsOpen(false)

    document.addEventListener('mousedown', handlePointerDown)
    document.addEventListener('keydown', handleKeyDown)
    window.addEventListener('resize', closeMenu)
    window.addEventListener('scroll', handleScroll, true)

    menuRef.current?.querySelector('button:not(:disabled)')?.focus()

    return () => {
      document.removeEventListener('mousedown', handlePointerDown)
      document.removeEventListener('keydown', handleKeyDown)
      window.removeEventListener('resize', closeMenu)
      window.removeEventListener('scroll', handleScroll, true)
    }
  }, [isOpen])

  const runScan = (scan) => {
    setIsOpen(false)
    onRunScan?.(asset, scan.mode)
  }

  return (
    <>
      <button
        ref={triggerRef}
        className={`action-btn action-btn-outline scan-menu-trigger ${isOpen ? 'is-open' : ''}`}
        type="button"
        aria-haspopup="menu"
        aria-expanded={isOpen}
        onClick={() => (isOpen ? setIsOpen(false) : openMenu())}
        title="Choose a scan to run on this asset"
      >
        <Radar size={13} /> Scans
        <ChevronDown size={13} className="scan-menu-chevron" aria-hidden="true" />
      </button>

      {isOpen && position
        ? createPortal(
            <div
              ref={menuRef}
              className="scan-menu"
              role="menu"
              aria-label={`Scans for ${asset.name}`}
              style={{
                left: position.left,
                width: position.width,
                ...(position.top != null
                  ? { top: position.top }
                  : { bottom: position.bottom }),
              }}
            >
              <div className="scan-menu-header">
                <span>Run a scan</span>
                <strong>{asset.name}</strong>
              </div>

              <div className="scan-menu-list">
                {SCAN_CATALOG.map((scan) => {
                  const Icon = scan.icon
                  const isLocked = scan.requiresVerification

                  return (
                    <button
                      key={scan.id}
                      className="scan-menu-item"
                      type="button"
                      role="menuitem"
                      disabled={isLocked}
                      title={isLocked ? 'Verify a private page to unlock this scan' : undefined}
                      onClick={() => runScan(scan)}
                    >
                      <span className={`scan-menu-item-icon dashboard-stat-icon-${scan.tone}`}>
                        <Icon size={15} />
                      </span>
                      <span className="scan-menu-item-text">
                        <strong>{scan.name}</strong>
                        <small>{scan.description}</small>
                      </span>
                      {isLocked && <Lock size={13} className="scan-menu-lock" />}
                    </button>
                  )
                })}
              </div>

              {needsAuth && (
                <p className="scan-menu-hint">
                  <Lock size={12} /> Administrator approval required before scanning this private page.
                </p>
              )}
            </div>,
            document.body
          )
        : null}
    </>
  )
}
