// Cases ("expedientes") and per-client baselines, kept in this browser only
// (IndexedDB). A case groups the analyses, pasted outputs and notes of one
// ticket; a baseline is the analysis of a capture taken when the client's
// network worked, to compare new captures against. Nothing goes to a server:
// moving a case to another browser is an explicit JSON export and import.
//
// Saved analyses keep the aggregates and the findings but not the packet rows
// or the investigation session (those stay on the backend for a short time and
// are deleted with it).
//
// Pure helpers are tested with `node --test src/cases.test.ts`; the IndexedDB
// wrapper at the end is exercised in the browser.
import type { AnalysisResult } from './api.ts'

export interface AnalysisItem {
  id: string
  kind: 'analysis'
  savedAt: number
  label: string
  analysis: AnalysisResult
}

export interface TextItem {
  id: string
  kind: 'text'
  savedAt: number
  label: string
  text: string
}

export type CaseItem = AnalysisItem | TextItem

export interface CaseRecord {
  id: string
  name: string
  client: string
  createdAt: number
  updatedAt: number
  notes: string
  items: CaseItem[]
}

export interface BaselineRecord {
  /** Normalised client name: the key. */
  key: string
  client: string
  savedAt: number
  label: string
  analysis: AnalysisResult
}

export const MAX_NAME = 120
export const MAX_NOTES = 20_000
export const MAX_TEXT_ITEM = 500_000
export const MAX_IMPORT_CHARS = 100_000_000
const EXPORT_KIND = 'pcapanalyzer-case'
const EXPORT_VERSION = 1

export function newId(): string {
  const bytes = new Uint8Array(8)
  crypto.getRandomValues(bytes)
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('')
}

/** One line, no control characters, trimmed and clipped. */
export function cleanName(value: string, max = MAX_NAME): string {
  // eslint-disable-next-line no-control-regex
  return value.replace(/[\u0000-\u001f\u007f-\u009f]+/g, ' ').replace(/\s+/g, ' ').trim().slice(0, max)
}

/** Key of a client name: case, accents and spacing do not make two clients. */
export function clientKey(client: string): string {
  return cleanName(client)
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '')
    .toLowerCase()
}

/** The analysis as it is stored: no packet rows, no session. */
export function storableAnalysis(result: AnalysisResult): AnalysisResult {
  return {
    ...result,
    session: null,
    packet_list: { ...result.packet_list, rows: [] },
  }
}

export function newCase(name: string, client: string, now: number, id = newId()): CaseRecord {
  return { id, name: cleanName(name) || '—', client: cleanName(client), createdAt: now, updatedAt: now, notes: '', items: [] }
}

export function withAnalysis(record: CaseRecord, result: AnalysisResult, now: number, id = newId()): CaseRecord {
  const item: AnalysisItem = {
    id, kind: 'analysis', savedAt: now, label: cleanName(result.file.name), analysis: storableAnalysis(result),
  }
  return { ...record, updatedAt: now, items: [...record.items, item] }
}

export function withText(record: CaseRecord, label: string, text: string, now: number, id = newId()): CaseRecord {
  const item: TextItem = { id, kind: 'text', savedAt: now, label: cleanName(label) || '—', text: text.slice(0, MAX_TEXT_ITEM) }
  return { ...record, updatedAt: now, items: [...record.items, item] }
}

export function withoutItem(record: CaseRecord, itemId: string, now: number): CaseRecord {
  return { ...record, updatedAt: now, items: record.items.filter((item) => item.id !== itemId) }
}

export function withNotes(record: CaseRecord, notes: string, now: number): CaseRecord {
  return { ...record, updatedAt: now, notes: notes.slice(0, MAX_NOTES) }
}

export function newBaseline(client: string, result: AnalysisResult, now: number): BaselineRecord {
  const name = cleanName(client)
  return { key: clientKey(name), client: name, savedAt: now, label: cleanName(result.file.name), analysis: storableAnalysis(result) }
}

/** Most recently touched first. */
export function sortCases(cases: readonly CaseRecord[]): CaseRecord[] {
  return [...cases].sort((a, b) => b.updatedAt - a.updatedAt)
}

export function exportCase(record: CaseRecord): string {
  return JSON.stringify({ kind: EXPORT_KIND, version: EXPORT_VERSION, case: record })
}

const isObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value)

function looksLikeAnalysis(value: unknown): value is AnalysisResult {
  return isObject(value) && isObject(value.file) && isObject(value.summary) && Array.isArray(value.issues)
    && isObject(value.conversations) && isObject(value.meta) && isObject(value.packet_list)
}

/**
 * Reads an exported case. The file is untrusted: the shape is checked, names
 * and labels are cleaned, sizes are capped, and it gets a new id so an import
 * never overwrites a case that already exists. Returns null when it is not a
 * case file.
 */
export function importCase(text: string, now: number, id = newId()): CaseRecord | null {
  if (text.length > MAX_IMPORT_CHARS) return null
  let data: unknown
  try {
    data = JSON.parse(text)
  } catch {
    return null
  }
  if (!isObject(data) || data.kind !== EXPORT_KIND || !isObject(data.case)) return null
  const raw = data.case
  if (typeof raw.name !== 'string' || !Array.isArray(raw.items)) return null
  const items: CaseItem[] = []
  for (const entry of raw.items) {
    if (!isObject(entry)) continue
    const savedAt = typeof entry.savedAt === 'number' && Number.isFinite(entry.savedAt) ? entry.savedAt : now
    const label = cleanName(typeof entry.label === 'string' ? entry.label : '') || '—'
    if (entry.kind === 'analysis' && looksLikeAnalysis(entry.analysis)) {
      items.push({ id: newId(), kind: 'analysis', savedAt, label, analysis: storableAnalysis(entry.analysis) })
    } else if (entry.kind === 'text' && typeof entry.text === 'string') {
      items.push({ id: newId(), kind: 'text', savedAt, label, text: entry.text.slice(0, MAX_TEXT_ITEM) })
    }
  }
  return {
    id,
    name: cleanName(raw.name) || '—',
    client: cleanName(typeof raw.client === 'string' ? raw.client : ''),
    createdAt: typeof raw.createdAt === 'number' && Number.isFinite(raw.createdAt) ? raw.createdAt : now,
    updatedAt: now,
    notes: typeof raw.notes === 'string' ? raw.notes.slice(0, MAX_NOTES) : '',
    items,
  }
}

/** Safe file name for an exported case. */
export function caseFileName(record: CaseRecord): string {
  const base = `${record.client ? `${record.client}-` : ''}${record.name}`
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '')
    .replace(/[^A-Za-z0-9._-]+/g, '-')
    .replace(/-+/g, '-')
    .replace(/^[-.]+|[-.]+$/g, '')
    .toLowerCase()
    .slice(0, 80)
  return `expediente-${base || 'caso'}.json`
}

// ------------------------------------------------------------------ IndexedDB

const DB_NAME = 'pcapanalyzer'
const DB_VERSION = 1
const CASES = 'cases'
const BASELINES = 'baselines'

export function storageAvailable(): boolean {
  return typeof indexedDB !== 'undefined'
}

function openDb(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open(DB_NAME, DB_VERSION)
    request.onupgradeneeded = () => {
      const db = request.result
      if (!db.objectStoreNames.contains(CASES)) db.createObjectStore(CASES, { keyPath: 'id' })
      if (!db.objectStoreNames.contains(BASELINES)) db.createObjectStore(BASELINES, { keyPath: 'key' })
    }
    request.onsuccess = () => resolve(request.result)
    request.onerror = () => reject(request.error ?? new Error('IndexedDB'))
  })
}

async function run<T>(store: string, mode: IDBTransactionMode, work: (s: IDBObjectStore) => IDBRequest<T>): Promise<T> {
  const db = await openDb()
  try {
    return await new Promise<T>((resolve, reject) => {
      const tx = db.transaction(store, mode)
      const request = work(tx.objectStore(store))
      tx.oncomplete = () => resolve(request.result)
      tx.onerror = () => reject(tx.error ?? request.error ?? new Error('IndexedDB'))
      tx.onabort = () => reject(tx.error ?? new Error('IndexedDB'))
    })
  } finally {
    db.close()
  }
}

export const caseStore = {
  list: async (): Promise<CaseRecord[]> => sortCases(await run<CaseRecord[]>(CASES, 'readonly', (s) => s.getAll())),
  put: (record: CaseRecord): Promise<IDBValidKey> => run(CASES, 'readwrite', (s) => s.put(record)),
  remove: (id: string): Promise<undefined> => run(CASES, 'readwrite', (s) => s.delete(id)),
}

export const baselineStore = {
  list: async (): Promise<BaselineRecord[]> =>
    (await run<BaselineRecord[]>(BASELINES, 'readonly', (s) => s.getAll())).sort((a, b) => a.client.localeCompare(b.client)),
  put: (record: BaselineRecord): Promise<IDBValidKey> => run(BASELINES, 'readwrite', (s) => s.put(record)),
  remove: (key: string): Promise<undefined> => run(BASELINES, 'readwrite', (s) => s.delete(key)),
}
