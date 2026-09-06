// SPDX-License-Identifier: MIT

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { DataTable, VIRTUALIZE_ABOVE, type Column } from "./DataTable";

interface Row {
  name: string;
  count: number;
}

const columns: Column<Row>[] = [
  { key: "name", header: "Name", render: (r) => r.name },
  { key: "count", header: "Count", numeric: true, render: (r) => r.count },
];

const rows = (n: number): Row[] =>
  Array.from({ length: n }, (_, i) => ({ name: `row-${i}`, count: i }));

function renderTable(props: Partial<React.ComponentProps<typeof DataTable<Row>>> = {}) {
  return render(
    <DataTable rows={rows(3)} columns={columns} rowKey={(r) => r.name} {...props} />,
  );
}

/** Data rows, excluding the header row. */
function dataRows() {
  return screen.getAllByRole("row").filter((r) => r.getAttribute("aria-rowindex") !== null);
}

/**
 * Give elements a real size.
 *
 * jsdom reports every element as 0x0, and a virtualizer asked to fill a zero-height
 * viewport correctly renders nothing — so without this the virtualized assertions pass
 * against a blank table and prove nothing.
 */
beforeEach(() => {
  vi.spyOn(HTMLElement.prototype, "getBoundingClientRect").mockReturnValue({
    width: 900,
    height: 560,
    top: 0,
    left: 0,
    right: 900,
    bottom: 560,
    x: 0,
    y: 0,
    toJSON: () => ({}),
  });
  Object.defineProperty(HTMLElement.prototype, "offsetHeight", {
    configurable: true,
    value: 560,
  });
});

afterEach(() => vi.restoreAllMocks());

describe("DataTable", () => {
  it("renders a header and every cell", () => {
    renderTable();
    expect(screen.getByRole("columnheader", { name: "Name" })).toBeInTheDocument();
    expect(screen.getByText("row-0")).toBeInTheDocument();
    expect(dataRows()).toHaveLength(3);
  });

  /** Built from divs (virtualization needs absolute positioning), so the ARIA roles are
   *  what keep it a table to a screen reader. */
  it("carries table semantics despite not being a <table>", () => {
    renderTable();
    const table = screen.getByRole("table");
    expect(table).toHaveAttribute("aria-rowcount", "3");
    expect(dataRows()[0]).toHaveAttribute("aria-rowindex", "1");
  });

  it("shows the empty message instead of an empty grid", () => {
    renderTable({ rows: [], empty: "No nodes have joined." });
    expect(screen.getByText("No nodes have joined.")).toBeInTheDocument();
    expect(screen.queryByRole("table")).not.toBeInTheDocument();
  });

  /** A skeleton, not a spinner: it holds the layout still so the page does not jump when
   *  data lands, and says "a table is coming" rather than "something is happening". */
  it("shows a skeleton rather than an empty message while pending", () => {
    const { container } = renderTable({
      rows: [],
      isPending: true,
      empty: "No nodes have joined.",
    });
    expect(screen.queryByText("No nodes have joined.")).not.toBeInTheDocument();
    expect(container.querySelectorAll(".animate-pulse").length).toBeGreaterThan(0);
    // Purely decorative, so it is hidden from assistive tech rather than announced as
    // a row of meaningless cells.
    expect(container.querySelector('[aria-hidden="true"]')).toBeInTheDocument();
  });

  it("passes the clicked row to onRowClick", async () => {
    const onRowClick = vi.fn();
    renderTable({ onRowClick });
    await userEvent.click(screen.getByText("row-1"));
    expect(onRowClick).toHaveBeenCalledWith({ name: "row-1", count: 1 });
  });

  it("is not clickable when no handler is given", () => {
    renderTable();
    expect(dataRows()[0]).not.toHaveClass("cursor-pointer");
  });

  /**
   * The reason this component exists. Below the threshold every row is in the DOM;
   * above it only a window is, so a 5000-node cluster is a few dozen elements rather
   * than five thousand.
   */
  it("renders every row below the virtualization threshold", () => {
    renderTable({ rows: rows(VIRTUALIZE_ABOVE) });
    expect(dataRows()).toHaveLength(VIRTUALIZE_ABOVE);
  });

  it("renders far fewer DOM rows than data rows above the threshold", () => {
    renderTable({ rows: rows(5000) });
    const rendered = dataRows().length;
    // Enough to fill a 560px viewport at ~41px a row, plus overscan — nowhere near 5000.
    expect(rendered).toBeGreaterThan(10);
    expect(rendered).toBeLessThan(200);
    // aria-rowcount still tells assistive tech the real size — virtualizing must not
    // make the table claim it holds only what is painted.
    expect(screen.getByRole("table")).toHaveAttribute("aria-rowcount", "5000");
  });

  /** A stable key per row is what lets React keep a row's DOM node while its status
   *  ticks, instead of remounting and losing focus/scroll. */
  it("keys rows by the caller's key, not by index", () => {
    const rowKey = vi.fn((r: Row) => r.name);
    renderTable({ rowKey });
    expect(rowKey).toHaveBeenCalled();
    expect(rowKey.mock.results.map((r) => r.value)).toContain("row-0");
  });
});
