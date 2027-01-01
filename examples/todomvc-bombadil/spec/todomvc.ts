// Bombadil LTL specification for TodoMVC (adapted from owickstrom/bombadil-playground).

import { always, next, now } from "@antithesishq/bombadil";
import { ActionGenerator, CharSet } from "@antithesishq/bombadil/actions";
import {
  type ActionTemplate,
  actions,
  extract,
  getFingerprint,
  type State,
  weighted,
} from "@antithesishq/bombadil/browser";
import {
  clicks,
  inputs,
  navigation,
  scroll,
} from "@antithesishq/bombadil/browser/defaults/actions";

export {
  noConsoleErrors,
  noHttpErrorCodes,
  noUncaughtExceptions,
  noUnhandledPromiseRejections,
} from "@antithesishq/bombadil/browser/defaults/properties";

function normalizeText(value: string | null | undefined): string | null {
  if (value == null) return null;
  const trimmed = value.trim();
  return trimmed === "" ? null : trimmed;
}

function isVisible(el: Element | null): boolean {
  if (!el) return false;
  const htmlEl = el as HTMLElement;
  const style = htmlEl.ownerDocument.defaultView?.getComputedStyle(htmlEl);
  if (!style) return true;
  return (
    style.display !== "none" &&
    style.visibility !== "hidden" &&
    style.opacity !== "0"
  );
}

function parseIntSafe(text: string | null): number | null {
  if (text == null) return null;
  const trimmed = text.trim();
  if (trimmed === "") return null;
  const n = Number.parseInt(trimmed, 10);
  return Number.isNaN(n) ? null : n;
}

function arraysEqual(a: unknown[] | null, b: unknown[] | null): boolean {
  if (!a && !b) return true;
  if (!a || !b) return false;
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

function getCenterPoint(el: Element): { x: number; y: number } | null {
  const rect = el.getBoundingClientRect();
  if (rect.width > 0 && rect.height > 0) {
    return {
      x: rect.left + rect.width / 2,
      y: rect.top + rect.height / 2,
    };
  }
  return null;
}

type TodoItem = {
  index: number;
  text: string;
  checked: boolean | null;
  isEditing: boolean;
};

function getItems(state: State): TodoItem[] {
  const liNodes = Array.from(
    state.document.querySelectorAll(".todo-list li"),
  ) as HTMLElement[];

  const result: TodoItem[] = [];

  liNodes.forEach((li, index) => {
    const style = state.window.getComputedStyle(li);
    const itemVisible = style.display !== "none";
    const isEditing = li.classList.contains("editing");

    const label = li.querySelector("label") as HTMLElement | null;
    const labelVisible = !!(label && isVisible(label));
    const text = normalizeText(label?.textContent) ?? "";

    const cb = li.querySelector(
      "input[type=checkbox]",
    ) as HTMLInputElement | null;
    const checked = cb ? cb.checked : null;

    if (itemVisible && (labelVisible || isEditing)) {
      result.push({ index, text, checked, isEditing });
    }
  });

  return result;
}

function getEditInput(state: State): { text: string; active: boolean } | null {
  const edit = state.document.querySelector(".todo-list li .edit") as
    | HTMLInputElement
    | HTMLTextAreaElement
    | null;

  if (!edit || !isVisible(edit)) return null;

  const active = state.document.activeElement === edit;
  const text = (edit as HTMLInputElement).value ?? edit.textContent ?? "";

  return { text, active };
}

// Extractors

const selectedFilter = extract((state) => {
  const el = state.document.querySelector(
    ".todoapp .filters a.selected",
  ) as HTMLElement | null;
  if (!el || !isVisible(el)) return null;
  return normalizeText(el.textContent);
});

const editInput = extract((state) => getEditInput(state));

const itemsCount = extract((state) => getItems(state).length);

const itemsUncheckedCount = extract(
  (state) => getItems(state).filter((i) => i.checked === false).length,
);

const itemsCheckedCount = extract(
  (state) => getItems(state).filter((i) => i.checked === true).length,
);

const itemsUnknownCheckedCount = extract(
  (state) => getItems(state).filter((i) => i.checked === null).length,
);

const itemsInEditModeCount = extract(
  (state) => getItems(state).filter((i) => i.isEditing).length,
);

const items = extract((state) => getItems(state));

const isInEditMode = extract((state) => {
  const editing = getItems(state).filter((i) => i.isEditing).length;
  return editing >= 1 && getEditInput(state) != null;
});

const newTodoInputExists = extract(
  (state) => state.document.querySelector(".todoapp .new-todo") !== null,
);

const newTodoPendingText = extract((state) => {
  const el = state.document.querySelector(
    ".todoapp .new-todo",
  ) as HTMLInputElement | null;
  return el?.value ?? "";
});

const newTodoInputActive = extract((state) => {
  const el = state.document.querySelector(
    ".todoapp .new-todo",
  ) as HTMLInputElement | null;
  return el !== null && state.document.activeElement === el;
});

const newTodoInput = extract((state) => {
  const el = state.document.querySelector(
    ".todoapp .new-todo",
  ) as HTMLInputElement | null;
  if (!el) return null;
  const point = getCenterPoint(el);
  if (!point) return null;
  return { point, fingerprint: getFingerprint(el) };
});

const todoCount = extract((state) => {
  const el = state.document.querySelector(
    ".todoapp .todo-count",
  ) as HTMLElement | null;
  if (!el || !isVisible(el)) return null;

  const strong = el.querySelector("strong") as HTMLElement | null;
  const text = normalizeText(strong?.textContent ?? el.textContent);
  if (!text) return null;

  const first = text.split(/\s+/)[0] ?? null;
  return parseIntSafe(first);
});

const itemsLeft = extract((state) => {
  const el = state.document.querySelector(
    ".todoapp .todo-count",
  ) as HTMLElement | null;
  if (!el || !isVisible(el)) return null;
  return normalizeText(el.innerText);
});

const availableFilters = extract((state) => {
  const nodes = Array.from(
    state.document.querySelectorAll(".todoapp .filters a"),
  ) as HTMLElement[];
  return nodes
    .filter(isVisible)
    .map((el) => normalizeText(el.textContent))
    .filter((x): x is string => x !== null);
});

const toggleAllLabel = extract((state) => {
  const el = state.document.querySelector(
    ".todoapp label[for^=toggle-all], .todoapp .toggle-all-label",
  ) as HTMLElement | null;
  if (!el || !isVisible(el)) return null;
  return el.textContent ?? "";
});

const todoLabels = extract((state) => {
  const liNodes = Array.from(
    state.document.querySelectorAll(".todo-list li"),
  ) as HTMLElement[];

  return liNodes
    .filter((li) => {
      const style = state.window.getComputedStyle(li);
      if (style.display === "none") return false;
      return !li.classList.contains("editing");
    })
    .map((li) => {
      const label = li.querySelector("label") as HTMLElement | null;
      if (!label || !isVisible(label)) return null;
      const point = getCenterPoint(label);
      if (!point) return null;
      return { point, fingerprint: getFingerprint(label) };
    })
    .filter((x): x is NonNullable<typeof x> => x !== null);
});

// Safety and temporal invariants

export const filtersExist = always(() => {
  const filters = availableFilters.current;
  if (filters.length === 0 || itemsCount.current === 0) return true;
  return arraysEqual(filters, ["All", "Active", "Completed"]);
});

export const toggleAllExists = always(() => {
  if (isInEditMode.current) return true;
  const filter = selectedFilter.current;
  if (filter == null || availableFilters.current.length === 0) return true;
  if (itemsCount.current === 0 || filter === "Completed") return true;
  return toggleAllLabel.current != null;
});

export const filtersCorrect = always(() => {
  const filter = selectedFilter.current;
  const itemsNowCount = itemsCount.current;
  const uncheckedNowCount = itemsUncheckedCount.current;
  const unknownNowCount = itemsUnknownCheckedCount.current;
  const count = todoCount.current;

  if (filter == null) return itemsNowCount === 0;
  if (filter === "All") {
    if (count == null) return true;
    return (
      count >= uncheckedNowCount &&
      count <= uncheckedNowCount + unknownNowCount &&
      count <= itemsNowCount
    );
  }
  if (filter === "Active") {
    if (count == null) return true;
    return itemsNowCount === count;
  }
  if (filter === "Completed") return true;
  return false;
});

export const editModeHasItems = always(() => {
  if (!isInEditMode.current) return true;
  return itemsCount.current > 0;
});

export const noBlankTodos = always(() =>
  items.current.every((i) => i.text.trim() !== ""),
);

export const itemsLeftPluralized = always(() => {
  const count = todoCount.current;
  const text = itemsLeft.current;
  if (count == null || count === 0) return true;
  if (text == null) return false;
  const parts = text
    .trim()
    .split(/\s+/)
    .map((p) => p.replace(/[!.,;:?]+$/, ""));
  return count === 1 ? parts.includes("item") : parts.includes("items");
});

export const filterChangePreservesPendingText = always(() => {
  const pendingTextNow = newTodoPendingText.current;
  const filterNow = selectedFilter.current;
  const filtersNow = availableFilters.current;

  return now(() => filtersNow.length > 0)
    .and(now(() => pendingTextNow.trim() !== ""))
    .and(next(() => availableFilters.current.length > 0))
    .and(next(() => filterNow !== selectedFilter.current))
    .implies(next(() => newTodoPendingText.current === pendingTextNow));
});

export const filterChangeDoesNotCreateItems = always(() => {
  const filterNow = selectedFilter.current;
  const filtersNow = availableFilters.current;
  const todoCountNow = todoCount.current;

  return now(() => filtersNow.length > 0)
    .and(now(() => todoCountNow != null))
    .and(next(() => availableFilters.current.length > 0))
    .and(next(() => filterNow !== selectedFilter.current))
    .implies(next(() => todoCount.current === todoCountNow));
});

export const filterToAllShowsMoreItems = always(() => {
  const filterNow = selectedFilter.current;
  const filtersNow = availableFilters.current;
  const itemsCountNow = itemsCount.current;

  return now(() => filtersNow.length > 0)
    .and(
      now(() => filterNow === "Active").or(
        now(() => filterNow === "Completed"),
      ),
    )
    .and(next(() => availableFilters.current.length > 0))
    .and(next(() => selectedFilter.current === "All"))
    .implies(next(() => itemsCount.current >= itemsCountNow));
});

export const filterFromAllShowsFewerItems = always(() => {
  const filterNow = selectedFilter.current;
  const filtersNow = availableFilters.current;
  const itemsCountNow = itemsCount.current;

  return now(() => filtersNow.length > 0)
    .and(now(() => filterNow === "All"))
    .and(next(() => availableFilters.current.length > 0))
    .and(
      next(() => selectedFilter.current === "Active").or(
        next(() => selectedFilter.current === "Completed"),
      ),
    )
    .implies(next(() => itemsCount.current <= itemsCountNow));
});

export const addingItemPreservesFilter = always(() => {
  const filterNow = selectedFilter.current;
  const filtersNow = availableFilters.current;
  const todoCountNow = todoCount.current;
  const pendingTextNow = newTodoPendingText.current;

  return now(() => filtersNow.length > 0)
    .and(now(() => pendingTextNow.trim() !== ""))
    .and(now(() => todoCountNow != null))
    .and(next(() => availableFilters.current.length > 0))
    .and(next(() => newTodoPendingText.current.trim() === ""))
    .and(
      next(() => {
        const todoCountNext = todoCount.current;
        return (
          todoCountNow != null &&
          todoCountNext != null &&
          todoCountNext > todoCountNow
        );
      }),
    )
    .implies(next(() => selectedFilter.current === filterNow));
});

// Action generators

const waitForAppToLoad = actions(() => {
  if (!newTodoInputExists.current && availableFilters.current.length === 0) {
    return ["Wait"];
  }
  return [];
});

const focusNewTodoInput: ActionGenerator<ActionTemplate> = actions(() => {
  if (
    !newTodoInputExists.current ||
    newTodoInputActive.current ||
    isInEditMode.current
  ) {
    return [];
  }
  const target = newTodoInput.current;
  if (!target) return [];
  return [{ Click: target }];
});

const editTodo: ActionGenerator<ActionTemplate> = actions(() => {
  if (isInEditMode.current || itemsCount.current === 0) return [];
  return todoLabels.current.map((target) => ({ DoubleClick: target }));
});

const typePendingText = actions(() => {
  if (
    !newTodoInputExists.current ||
    !newTodoInputActive.current ||
    isInEditMode.current
  ) {
    return [];
  }
  return [
    {
      TypeText: {
        text: { CharSet: CharSet.fromLiterals("foo", "bar", "baz") },
      },
    },
    { PressKey: { code: 8 } },
  ];
});

const typeEditText = actions(() => {
  if (!isInEditMode.current || !editInput.current) return [];
  return [
    {
      TypeText: {
        text: { CharSet: CharSet.fromLiterals("foo", "bar", "baz") },
      },
    },
    { PressKey: { code: 8 } },
  ];
});

const abortEdit = actions(() => {
  if (!isInEditMode.current) return [];
  return [{ PressKey: { code: 27 } }];
});

const commitEdit = actions(() => {
  if (!isInEditMode.current || !editInput.current) return [];
  return [{ PressKey: { code: 13 } }];
});

const createTodo = actions(() => {
  if (
    !newTodoInputExists.current ||
    !newTodoInputActive.current ||
    newTodoPendingText.current.trim() === "" ||
    isInEditMode.current
  ) {
    return [];
  }
  return [{ PressKey: { code: 13 } }];
});

export const todomvcActions = weighted([
  [10, typePendingText],
  [10, typeEditText],
  [7, clicks],
  [7, focusNewTodoInput],
  [7, editTodo],
  [7, commitEdit],
  [5, abortEdit],
  [5, createTodo],
  [1, inputs],
  [1, scroll],
  [1, navigation],
  [1, waitForAppToLoad],
]);
