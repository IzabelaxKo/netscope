function getScanModules(results) {
  return results.modules && typeof results.modules === 'object' && !Array.isArray(results.modules)
    ? results.modules
    : {}
}

export function getSecurityAssessment(scanType, results) {
  const scanResults =
    results && typeof results === 'object' && !Array.isArray(results) ? results : {}
  const modules = getScanModules(scanResults)
  const tlsResult =
    scanType === 'full_scan'
      ? modules.tls_check
      : scanType === 'tls_check'
        ? scanResults
        : null
  const httpResult =
    scanType === 'full_scan'
      ? modules.http_check
      : scanType === 'http_check'
        ? scanResults
        : null
  const checks = []

  if (tlsResult && !tlsResult.skipped) {
    const tlsError = typeof tlsResult.error === 'string' ? tlsResult.error : ''
    if (tlsResult.valid === true) {
      checks.push({
        label: 'TLS certificate verification',
        passed: true,
        detail: 'The TLS certificate was verified by the scan.',
      })
    } else if (
      tlsResult.valid === false &&
      (!tlsError || /certificate verification failed/i.test(tlsError))
    ) {
      checks.push({
        label: 'TLS certificate verification',
        passed: false,
        detail: tlsError || 'The certificate was reported as invalid.',
      })
    }

    const daysUntilExpiry = Number(tlsResult.days_until_expiry)
    if (
      tlsResult.valid === true &&
      tlsResult.days_until_expiry !== null &&
      tlsResult.days_until_expiry !== undefined &&
      Number.isFinite(daysUntilExpiry)
    ) {
      checks.push({
        label: 'Certificate expiry window',
        passed: daysUntilExpiry > 14,
        detail:
          daysUntilExpiry > 14
            ? `${daysUntilExpiry} days remain before expiry.`
            : `Only ${daysUntilExpiry} days remain before expiry.`,
      })
    }
  }

  if (
    httpResult &&
    !httpResult.skipped &&
    !httpResult.error &&
    httpResult.status_code !== null &&
    httpResult.status_code !== undefined
  ) {
    const finalUrl = httpResult.final_url || httpResult.url
    if (typeof finalUrl === 'string') {
      const usesHttps = /^https:/i.test(finalUrl)
      checks.push({
        label: 'HTTPS transport',
        passed: usesHttps,
        detail: usesHttps
          ? 'The final HTTP response uses HTTPS.'
          : 'The final HTTP response does not use HTTPS.',
      })

      const headers =
        httpResult.headers && typeof httpResult.headers === 'object' && !Array.isArray(httpResult.headers)
          ? Object.entries(httpResult.headers).reduce((normalized, [name, value]) => {
              normalized[name.toLowerCase()] = typeof value === 'string' ? value.trim() : ''
              return normalized
            }, {})
          : {}
      const hasHeader = (name) => Boolean(headers[name])
      const addHeaderCheck = (label, names, requirement) => {
        const present = names.some(hasHeader)
        checks.push({
          label,
          passed: present,
          detail: present
            ? `${requirement} was observed in the response.`
            : `${requirement} was not observed in the response.`,
        })
      }

      if (usesHttps) {
        addHeaderCheck(
          'HTTP Strict Transport Security',
          ['strict-transport-security'],
          'Strict-Transport-Security',
        )
      }
      addHeaderCheck(
        'Content and frame protections',
        ['content-security-policy', 'x-frame-options'],
        'Content-Security-Policy or X-Frame-Options',
      )
      addHeaderCheck(
        'MIME sniffing protection',
        ['x-content-type-options'],
        'X-Content-Type-Options',
      )
      addHeaderCheck('Referrer policy', ['referrer-policy'], 'Referrer-Policy')
    }
  }

  const passedCount = checks.filter((check) => check.passed).length
  return {
    checks,
    passedCount,
    totalCount: checks.length,
    score: checks.length ? Math.round((passedCount / checks.length) * 100) : null,
  }
}
