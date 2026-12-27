function isAllowedTab(tab, allowedTabs) {
  return allowedTabs.includes(tab)
}

export function parseDashboardRoute(search, allowedTabs) {
  const params = new URLSearchParams(search)
  const fallbackTab = allowedTabs.includes('overview') ? 'overview' : allowedTabs[0]
  const view = params.get('view')

  if (view === 'report') {
    const rawScanId = params.get('scanId') || ''
    const scanId = Number(rawScanId)
    const returnTo = params.get('returnTo')

    return {
      tab: isAllowedTab(returnTo, allowedTabs) ? returnTo : fallbackTab,
      reportId: /^\d+$/.test(rawScanId) && Number.isSafeInteger(scanId) && scanId > 0
        ? scanId
        : null,
    }
  }

  return {
    tab: isAllowedTab(view, allowedTabs) ? view : fallbackTab,
    reportId: null,
  }
}

export function serializeDashboardRoute(search, route) {
  const params = new URLSearchParams(search)
  const scanId = Number(route.reportId)

  if (Number.isSafeInteger(scanId) && scanId > 0) {
    params.set('view', 'report')
    params.set('scanId', String(scanId))
    params.set('returnTo', route.tab)
  } else {
    params.delete('scanId')
    params.delete('returnTo')
    if (route.tab === 'overview') {
      params.delete('view')
    } else {
      params.set('view', route.tab)
    }
  }

  return params.toString()
}
