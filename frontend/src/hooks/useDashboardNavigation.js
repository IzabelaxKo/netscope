import { useCallback, useEffect, useState } from 'react'
import {
  parseDashboardRoute,
  serializeDashboardRoute,
} from '../utils/dashboardNavigation.js'

function getHistoryState(reportEntry) {
  const currentState = window.history.state
  const preservedState =
    currentState && typeof currentState === 'object' ? currentState : {}

  return {
    ...preservedState,
    netscopeDashboard: true,
    netscopeReportEntry: reportEntry,
  }
}

export default function useDashboardNavigation(allowedTabs) {
  const [route, setRoute] = useState(() =>
    parseDashboardRoute(window.location.search, allowedTabs),
  )

  useEffect(() => {
    const handlePopState = () => {
      setRoute(parseDashboardRoute(window.location.search, allowedTabs))
    }

    window.addEventListener('popstate', handlePopState)
    return () => window.removeEventListener('popstate', handlePopState)
  }, [allowedTabs])

  useEffect(() => {
    const normalizedSearch = serializeDashboardRoute(window.location.search, route)
    if (normalizedSearch === window.location.search.replace(/^\?/, '')) return

    const url = new URL(window.location.href)
    url.search = normalizedSearch
    window.history.replaceState(getHistoryState(false), '', url)
  }, [allowedTabs, route])

  const navigate = useCallback((tab, { reportId = null, replace = false } = {}) => {
    const nextTab = allowedTabs.includes(tab)
      ? tab
      : allowedTabs.includes('overview')
        ? 'overview'
        : allowedTabs[0]
    const nextReportId =
      Number.isSafeInteger(Number(reportId)) && Number(reportId) > 0
        ? Number(reportId)
        : null
    const nextRoute = { tab: nextTab, reportId: nextReportId }
    const nextSearch = serializeDashboardRoute(window.location.search, nextRoute)
    const currentRoute = parseDashboardRoute(window.location.search, allowedTabs)
    const sameRoute =
      currentRoute.tab === nextRoute.tab &&
      currentRoute.reportId === nextRoute.reportId

    const url = new URL(window.location.href)
    url.search = nextSearch

    if (sameRoute) {
      if (url.search !== window.location.search) {
        window.history.replaceState(
          getHistoryState(Boolean(nextReportId) && !replace),
          '',
          url,
        )
      }
      setRoute(nextRoute)
      return
    }

    const state = getHistoryState(Boolean(nextReportId) && !replace)
    window.history[replace ? 'replaceState' : 'pushState'](state, '', url)
    setRoute(nextRoute)
  }, [allowedTabs])

  const returnFromReport = useCallback((tab) => {
    if (window.history.state?.netscopeReportEntry) {
      window.history.back()
      return
    }

    navigate(tab, { replace: true })
  }, [navigate])

  return { route, navigate, returnFromReport }
}
