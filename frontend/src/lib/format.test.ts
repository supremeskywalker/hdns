import { describe, expect, it } from 'vitest'
import { chartTime, compact, dateTime, lines, number, percent } from './format'

describe('display formatting', () => {
  it('uses the local number formatter without inventing precision', () => {
    expect(number(12000)).toBe(new Intl.NumberFormat().format(12000))
    expect(compact(12000)).toBe(new Intl.NumberFormat(undefined, { notation: 'compact', maximumFractionDigits: 1 }).format(12000))
    expect(percent(12.345)).toBe(`${new Intl.NumberFormat(undefined, { maximumFractionDigits: 1 }).format(12.345)}%`)
  })
  it('formats ISO timestamps in the browser local timezone', () => {
    const iso = '2027-01-01T12:30:00Z'
    expect(dateTime(iso)).toBe(new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short' }).format(new Date(iso)))
  })
  it('handles absent and malformed dates', () => {
    expect(dateTime(null)).toBe('Never')
    expect(dateTime('not-a-date')).toBe('Unknown time')
    expect(chartTime('not-a-date', '24h')).toBe('—')
  })
  it('parses custom rules without altering their syntax', () => {
    expect(lines(' ||example.org^ \r\n\r\n @@||safe.example^\n  /ads[0-9]+/ ')).toEqual(['||example.org^', '@@||safe.example^', '/ads[0-9]+/'])
    expect(lines(' \n ')).toEqual([])
  })
})
