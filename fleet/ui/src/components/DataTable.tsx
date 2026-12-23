// SPDX-License-Identifier: MIT

/**
 * The table every list page uses. Virtualized, so a 5000-node cluster renders a few
 * dozen rows rather than five thousand.
 *
 * Built from `div`s with ARIA table roles rather than `<table>`: virtualization needs
 * absolutely-positioned rows inside a scroll container, which a real table's layout
 * algorithm fights. The roles keep it a table to a screen reader.
 *
 * Below `VIRTUALIZE_ABOVE` rows it renders them all — virtualization has a real cost
 * (a scroll container of fixed height, rows that can't size to their content) and most
 * clusters have a handful of apps.
 */
import { useRef, type ReactNode } from "react";
import { useVirtualizer } from "@tanstack/react-virtual";
import { Empty, Skeleton } from "./ui";

export const VIRTUALIZE_ABOVE = 100;
// Matches the rendered row height (py-3 + a 15px line) so the virtualizer's geometry
// and the real DOM agree; a mismatch shows as drift while scrolling.
const ROW_HEIGHT = 49;

export interface Column<T> {
  /** Stable identity, and the header text unless `header` is given. */
  key: string;
  header?: ReactNode;
  /** Grid track for this column. Defaults to `minmax(8rem,1fr)`. */
  width?: string;
  numeric?: boolean;
  render: (row: T) => ReactNode;
}

export interface DataTableProps<T> {
  rows: T[];
  columns: Column<T>[];
  rowKey: (row: T) => string;
  onRowClick?: (row: T) => void;
  isPending?: boolean;
  empty?: ReactNode;
  /** Height of the scroll viewport once virtualized. */
  maxHeight?: number;
  /** Decoration for the empty state. */
  emptyIcon?: ReactNode;
}

export function DataTable<T>({
  rows,
  columns,
  rowKey,
  onRowClick,
  isPending,
  empty = "Nothing here.",
  emptyIcon,
  maxHeight = 560,
}: DataTableProps<T>) {
  const scrollRef = useRef<HTMLDivElement>(null);
  const virtualize = rows.length > VIRTUALIZE_ABOVE;

  const virtualizer = useVirtualizer({
    count: rows.length,
    getScrollElement: () => scrollRef.current,
    estimateSize: () => ROW_HEIGHT,
    // Render a little beyond the viewport so a fast scroll doesn't show blank rows.
    overscan: 12,
    enabled: virtualize,
  });

  const template = columns.map((c) => c.width ?? "minmax(8rem,1fr)").join(" ");

  if (isPending) return <Skeleton />;
  if (rows.length === 0) return <Empty icon={emptyIcon}>{empty}</Empty>;

  const header = (
    <div
      role="row"
      className="sticky top-0 z-10 grid border-b border-line bg-surface"
      style={{ gridTemplateColumns: template }}
    >
      {columns.map((c) => (
        <div
          key={c.key}
          role="columnheader"
          className={`truncate px-4 py-2.5 text-xs font-semibold text-muted ${
            c.numeric ? "text-right" : "text-left"
          }`}
        >
          {c.header ?? c.key}
        </div>
      ))}
    </div>
  );

  const rowClass = (i: number) =>
    `grid items-center transition-colors duration-100 ${i > 0 ? "border-t border-line" : ""} ${
      onRowClick ? "cursor-pointer hover:bg-surface-2" : "hover:bg-surface-2/50"
    }`;

  const cells = (row: T) =>
    columns.map((c) => (
      <div
        key={c.key}
        role="cell"
        className={`${virtualize ? "truncate" : "wrap-anywhere"} min-w-0 px-4 py-3 text-sm ${c.numeric ? "tnum text-right" : ""}`}
      >
        {c.render(row)}
      </div>
    ));

  return (
    <div role="table" className="min-w-min" aria-rowcount={rows.length}>
      {header}
      <div
        ref={scrollRef}
        className={virtualize ? "overflow-auto" : ""}
        style={virtualize ? { height: Math.min(maxHeight, rows.length * ROW_HEIGHT) } : undefined}
      >
        {virtualize ? (
          <div style={{ height: virtualizer.getTotalSize(), position: "relative" }}>
            {virtualizer.getVirtualItems().map((v) => {
              const row = rows[v.index];
              if (!row) return null;
              return (
                <div
                  key={rowKey(row)}
                  role="row"
                  aria-rowindex={v.index + 1}
                  onClick={onRowClick ? () => onRowClick(row) : undefined}
                  className={rowClass(v.index)}
                  style={{
                    gridTemplateColumns: template,
                    position: "absolute",
                    top: 0,
                    left: 0,
                    width: "100%",
                    height: v.size,
                    transform: `translateY(${v.start}px)`,
                  }}
                >
                  {cells(row)}
                </div>
              );
            })}
          </div>
        ) : (
          rows.map((row, i) => (
            <div
              key={rowKey(row)}
              role="row"
              aria-rowindex={i + 1}
              onClick={onRowClick ? () => onRowClick(row) : undefined}
              className={rowClass(i)}
              style={{ gridTemplateColumns: template }}
            >
              {cells(row)}
            </div>
          ))
        )}
      </div>
    </div>
  );
}
