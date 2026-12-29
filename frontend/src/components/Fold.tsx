import { createContext, useContext, useId, useMemo, useState, type ReactNode } from 'react'
import { useSettings } from '../settings'
import { ALL_CLOSED, ALL_OPEN, isOpen, toggled, type FoldState } from '../uiStyle'

interface Group {
  state: FoldState
  toggle: (id: string) => void
  /** Presentation mode: everything on screen, nothing folded. */
  flat: boolean
}

const GroupContext = createContext<Group | null>(null)

interface GroupProps {
  flat?: boolean
  /** The button that opens or closes them all; not worth it for one or two. */
  tools?: boolean
  children: ReactNode
}

/** Several folds one after another. */
export function FoldGroup({ flat = false, tools = true, children }: GroupProps) {
  const { t, uiStyle } = useSettings()
  const [state, setState] = useState<FoldState>(ALL_CLOSED)
  const group = useMemo<Group>(() => ({ state, flat, toggle: (id) => setState((s) => toggled(s, id)) }), [state, flat])
  return (
    <GroupContext.Provider value={group}>
      {uiStyle === 'minimal' && !flat && tools && (
        <div className="fold-tools" key="tools">
          <button type="button" className="link" onClick={() => setState(state.all ? ALL_CLOSED : ALL_OPEN)}>
            {t(state.all ? 'fold.closeAll' : 'fold.openAll')}
          </button>
        </div>
      )}
      {children}
    </GroupContext.Provider>
  )
}

interface Props {
  title: string
  /** What is inside, in a word: how many rows, the chosen option. */
  note?: ReactNode
  children: ReactNode
}

/**
 * In the minimalist look, a section closed into its title. In the full look the
 * wrapper leaves no trace. The content is always mounted, in the same place of
 * the tree: changing the look or closing a section loses nothing typed there.
 */
export default function Fold({ title, note, children }: Props) {
  const { uiStyle } = useSettings()
  const group = useContext(GroupContext)
  const id = useId()
  const [alone, setAlone] = useState(false)
  const folds = uiStyle === 'minimal' && !group?.flat
  const open = group ? isOpen(group.state, id) : alone
  return (
    <div className={folds ? 'fold on' : 'fold'}>
      {folds && (
        <h2 className="fold-title" key="title">
          <button type="button" aria-expanded={open} aria-controls={id}
            onClick={() => (group ? group.toggle(id) : setAlone(!alone))}>
            <span>{title}</span>
            {note !== undefined && note !== null && <span className="fold-note">{note}</span>}
          </button>
        </h2>
      )}
      <div className="fold-body" id={id} key="body" hidden={folds && !open}>{children}</div>
    </div>
  )
}
