import { useId, useState } from 'react'
import { X } from 'lucide-react'
import ModalDialog from './ModalDialog.jsx'

export function UserModal({ isOpen, onClose, onSave, initialData, isEdit }) {
  const titleId = useId()
  const [email, setEmail] = useState(initialData?.email || '')
  const [role, setRole] = useState(initialData?.role || 'user')
  const [password, setPassword] = useState('')
  const [error, setError] = useState('')

  if (!isOpen) return null

  const handleSubmit = (e) => {
    e.preventDefault()
    if (!email.trim()) {
      setError('Email is required')
      return
    }
    if (!isEdit && !password.trim()) {
      setError('Password is required')
      return
    }
    setError('')
    onSave({
      email: email.trim(),
      role,
      ...(password ? { password } : {}),
    })
  }

  return (
    <ModalDialog titleId={titleId} onClose={onClose}>
      <div className="modal-header">
        <h3 id={titleId}>{isEdit ? 'Edit User' : 'Add New User'}</h3>
        <button className="modal-close-btn" type="button" onClick={onClose} aria-label="Close modal">
          <X size={18} />
        </button>
      </div>
      <form className="modal-form" onSubmit={handleSubmit}>
        {error && <p className="dashboard-alert dashboard-alert-error">{error}</p>}
        <div className="modal-form-group">
          <label htmlFor="user-email">Email Address</label>
          <input
            id="user-email"
            type="email"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            placeholder="user@example.com"
            required
          />
        </div>
        <div className="modal-form-group">
          <label htmlFor="user-role">Role</label>
          <select
            id="user-role"
            value={role}
            onChange={(e) => setRole(e.target.value)}
          >
            <option value="user">User</option>
            <option value="admin">Administrator</option>
          </select>
        </div>
        {!isEdit && (
          <div className="modal-form-group">
            <label htmlFor="user-password">Initial Password</label>
            <input
              id="user-password"
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="Enter password"
              required
            />
          </div>
        )}
        <div className="modal-actions">
          <button className="action-btn action-btn-outline" type="button" onClick={onClose}>
            Cancel
          </button>
          <button className="action-btn action-btn-primary" type="submit">
            {isEdit ? 'Save Changes' : 'Create User'}
          </button>
        </div>
      </form>
    </ModalDialog>
  )
}
export function AssetModal({ isOpen, onClose, onSave, initialData, users = [], isEdit, showUserSelect = true }) {
  const titleId = useId()
  const [name, setName] = useState(initialData?.name || '')
  const [target, setTarget] = useState(initialData?.target || '')
  const [assetType, setAssetType] = useState(initialData?.asset_type || 'server')
  const [userId, setUserId] = useState(initialData?.user_id || users[0]?.id || '')
  const [error, setError] = useState('')

  if (!isOpen) return null

  const handleSubmit = (e) => {
    e.preventDefault()
    if (!name.trim() || !target.trim()) {
      setError('Asset name and target are required')
      return
    }
    setError('')
    onSave({
      name: name.trim(),
      target: target.trim(),
      asset_type: assetType,
      ...(!isEdit && showUserSelect && userId ? { user_id: Number(userId) } : {}),
    })
  }

  return (
    <ModalDialog titleId={titleId} onClose={onClose}>
      <div className="modal-header">
        <h3 id={titleId}>{isEdit ? 'Edit Asset' : 'Add New Asset'}</h3>
        <button className="modal-close-btn" type="button" onClick={onClose} aria-label="Close modal">
          <X size={18} />
        </button>
      </div>
      <form className="modal-form" onSubmit={handleSubmit}>
        {error && <p className="dashboard-alert dashboard-alert-error">{error}</p>}
        <div className="modal-form-group">
          <label htmlFor="asset-name">Asset Name</label>
          <input
            id="asset-name"
            type="text"
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="e.g. Internal Portal or Primary Web Gateway"
            required
          />
        </div>
        <div className="modal-form-group">
          <label htmlFor="asset-target">Target (IP / Host / URL)</label>
          <input
            id="asset-target"
            type="text"
            value={target}
            onChange={(e) => setTarget(e.target.value)}
            placeholder="e.g. 192.168.1.100 or https://internal.company.com"
            required
          />
        </div>
        <div className="modal-form-group">
          <label htmlFor="asset-type">Asset Type</label>
          <select
            id="asset-type"
            value={assetType}
            onChange={(e) => setAssetType(e.target.value)}
          >
            <option value="server">Server</option>
            <option value="workstation">Workstation</option>
            <option value="domain">Domain / Web App</option>
            <option value="network_device">Router / Firewall</option>
            <option value="cloud_instance">Cloud Instance</option>
            <option value="private_page">Private Page (Requires Admin Authorization)</option>
          </select>
          {assetType === 'private_page' && (
            <span style={{ fontSize: '0.74rem', color: 'var(--yellow)', marginTop: '2px' }}>
              🔒 Private pages require administrator authorization before scans can run.
            </span>
          )}
        </div>
        {!isEdit && showUserSelect && users.length > 0 && (
          <div className="modal-form-group">
            <label htmlFor="asset-user">Assigned Owner (User)</label>
            <select
              id="asset-user"
              value={userId}
              onChange={(e) => setUserId(e.target.value)}
            >
              {users.map((u) => (
                <option key={u.id} value={u.id}>
                  {u.email} (ID: {u.id})
                </option>
              ))}
            </select>
          </div>
        )}
        <div className="modal-actions">
          <button className="action-btn action-btn-outline" type="button" onClick={onClose}>
            Cancel
          </button>
          <button className="action-btn action-btn-primary" type="submit">
            {isEdit ? 'Save Changes' : 'Create Asset'}
          </button>
        </div>
      </form>
    </ModalDialog>
  )
}

export function RequestAuthModal({ isOpen, onClose, onSave, assets = [], preselectedAssetId }) {
  const titleId = useId()
  const descriptionId = `${titleId}-description`
  const [assetId, setAssetId] = useState(preselectedAssetId || (assets.length > 0 ? assets[0].id : ''))
  const [expiresInDays, setExpiresInDays] = useState('30')
  const [error, setError] = useState('')

  if (!isOpen) return null

  const targetAssetId = assetId || (assets.length > 0 ? assets[0].id : '')

  const handleSubmit = (e) => {
    e.preventDefault()
    if (!targetAssetId) {
      setError('Please select an asset to authorize')
      return
    }
    setError('')
    onSave({
      asset_id: Number(targetAssetId),
      expires_in_days: Number(expiresInDays),
    })
  }

  return (
    <ModalDialog titleId={titleId} descriptionId={descriptionId} onClose={onClose}>
      <div className="modal-header">
        <h3 id={titleId}>Request Scan Authorization</h3>
        <button className="modal-close-btn" type="button" onClick={onClose} aria-label="Close modal">
          <X size={18} />
        </button>
      </div>
      <p id={descriptionId} style={{ margin: '0 0 16px', color: 'var(--text-secondary)', fontSize: '0.85rem', lineHeight: '1.5' }}>
        This request asks an administrator to approve diagnostics for the selected asset. Approval is required before restricted scans can run.
      </p>
      <form className="modal-form" onSubmit={handleSubmit}>
        {error && <p className="dashboard-alert dashboard-alert-error">{error}</p>}
        <div className="modal-form-group">
          <label htmlFor="auth-asset">Target Private Asset</label>
          <select
            id="auth-asset"
            value={targetAssetId}
            onChange={(e) => setAssetId(e.target.value)}
            required
          >
            {assets.map((a) => (
              <option key={a.id} value={a.id}>
                {a.name} ({a.target}) {a.asset_type === 'private_page' ? '🔒 [Private Page]' : ''}
              </option>
            ))}
          </select>
        </div>
        <div className="modal-form-group">
          <label htmlFor="auth-validity">Requested Authorization Period</label>
          <select
            id="auth-validity"
            value={expiresInDays}
            onChange={(e) => setExpiresInDays(e.target.value)}
          >
            <option value="30">30 Days</option>
            <option value="60">60 Days</option>
            <option value="90">90 Days</option>
            <option value="365">1 Year</option>
          </select>
        </div>
        <div className="modal-actions">
          <button className="action-btn action-btn-outline" type="button" onClick={onClose}>
            Cancel
          </button>
          <button className="action-btn action-btn-primary" type="submit">
            Submit Authorization Request
          </button>
        </div>
      </form>
    </ModalDialog>
  )
}

export function ConfirmDialog({ isOpen, title, message, confirmText = 'Confirm', confirmVariant = 'danger', onConfirm, onClose }) {
  const titleId = useId()
  const descriptionId = `${titleId}-description`
  if (!isOpen) return null

  return (
    <ModalDialog
      titleId={titleId}
      descriptionId={descriptionId}
      onClose={onClose}
    >
      <div className="modal-header">
        <h3 id={titleId}>{title}</h3>
        <button className="modal-close-btn" type="button" onClick={onClose} aria-label="Close dialog">
          <X size={18} />
        </button>
      </div>
      <p id={descriptionId} style={{ margin: '0 0 20px', color: 'var(--text-secondary)', fontSize: '0.9rem', lineHeight: '1.5' }}>
        {message}
      </p>
      <div className="modal-actions">
        <button className="action-btn action-btn-outline" type="button" onClick={onClose} data-dialog-initial-focus>
          Cancel
        </button>
        <button
          className={`action-btn ${confirmVariant === 'danger' ? 'action-btn-danger' : 'action-btn-success'}`}
          type="button"
          onClick={onConfirm}
        >
          {confirmText}
        </button>
      </div>
    </ModalDialog>
  )
}
