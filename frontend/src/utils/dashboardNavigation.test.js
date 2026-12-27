import assert from 'node:assert/strict'
import test from 'node:test'
import {
  parseDashboardRoute,
  serializeDashboardRoute,
} from './dashboardNavigation.js'

const userTabs = ['overview', 'assets', 'scans', 'requests', 'activity']
const adminTabs = [...userTabs, 'accounts']

test('defaults to overview and rejects tabs unavailable to the current role', () => {
  assert.deepEqual(parseDashboardRoute('', userTabs), {
    tab: 'overview',
    reportId: null,
  })
  assert.deepEqual(parseDashboardRoute('?view=accounts', userTabs), {
    tab: 'overview',
    reportId: null,
  })
  assert.deepEqual(parseDashboardRoute('?view=accounts', adminTabs), {
    tab: 'accounts',
    reportId: null,
  })
})

test('reads a report link while keeping its allowed return tab', () => {
  assert.deepEqual(
    parseDashboardRoute('?view=report&scanId=42&returnTo=activity', userTabs),
    { tab: 'activity', reportId: 42 },
  )
})

test('rejects malformed report IDs and unsafe return tabs', () => {
  assert.deepEqual(
    parseDashboardRoute('?view=report&scanId=1.5&returnTo=accounts', userTabs),
    { tab: 'overview', reportId: null },
  )
  assert.deepEqual(
    parseDashboardRoute('?view=report&scanId=9007199254740992&returnTo=activity', userTabs),
    { tab: 'activity', reportId: null },
  )
})

test('serializes routes without dropping unrelated query parameters', () => {
  assert.equal(
    serializeDashboardRoute('?campaign=summer&view=assets', {
      tab: 'activity',
      reportId: null,
    }),
    'campaign=summer&view=activity',
  )
  assert.equal(
    serializeDashboardRoute('?campaign=summer&view=activity', {
      tab: 'overview',
      reportId: null,
    }),
    'campaign=summer',
  )
  assert.equal(
    serializeDashboardRoute('?campaign=summer', {
      tab: 'activity',
      reportId: 42,
    }),
    'campaign=summer&view=report&scanId=42&returnTo=activity',
  )
})
