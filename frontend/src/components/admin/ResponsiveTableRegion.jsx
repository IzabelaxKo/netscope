export default function ResponsiveTableRegion({ label, tableClassName, children }) {
  return (
    <>
      <p className="table-scroll-hint" aria-hidden="true">
        Scroll horizontally to view all columns.
      </p>
      <div
        className="dashboard-table-container"
        role="region"
        aria-label={`${label}. Scroll horizontally to view all columns.`}
        tabIndex={0}
      >
        <table className={`dashboard-table ${tableClassName}`}>
          {children}
        </table>
      </div>
    </>
  )
}
