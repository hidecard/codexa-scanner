import { AssetTreeNode } from '../assetTree';

export function AssetTreeBranch({ node, depth, expanded, onToggle, onSelect }: { node: AssetTreeNode; depth: number; expanded: Set<string>; onToggle: (id: string) => void; onSelect: (node: AssetTreeNode) => void }) {
  const hasChildren = node.children.length > 0;
  const isExpanded = expanded.has(node.id);
  const statusColor = node.status && /critical|high|unclaimed|open/i.test(node.status) ? 'text-rose-300' : node.status ? 'text-amber-300' : 'text-slate-500';
  return (
    <div className="min-w-0">
      <div className="flex min-w-0 items-center gap-1" style={{ paddingLeft: `${depth * 16}px` }}>
        {hasChildren ? <button type="button" onClick={() => onToggle(node.id)} className="w-5 shrink-0 rounded text-slate-400 hover:bg-slate-800" aria-label={`${isExpanded ? 'Collapse' : 'Expand'} ${node.label}`}>{isExpanded ? '▾' : '▸'}</button> : <span className="w-5 shrink-0" />}
        <button type="button" onClick={() => onSelect(node)} className="min-w-0 flex-1 rounded px-2 py-1 text-left text-xs hover:bg-slate-800">
          <span className={`mr-2 inline-block rounded border border-slate-700 px-1.5 py-0.5 text-[10px] uppercase ${node.type === 'root' ? 'text-emerald-300' : node.type === 'finding' || node.type === 'cve' ? 'text-rose-300' : 'text-sky-300'}`}>{node.type}</span>
          <span className="break-all text-slate-200">{node.label}</span>
          {node.status && <span className={`ml-2 ${statusColor}`}>{node.status}</span>}
          {node.meta && <span className="ml-2 break-all text-[11px] text-slate-500">{node.meta}</span>}
        </button>
      </div>
      {hasChildren && isExpanded && <div>{node.children.map((child) => <AssetTreeBranch key={child.id} node={child} depth={depth + 1} expanded={expanded} onToggle={onToggle} onSelect={onSelect} />)}</div>}
    </div>
  );
}

