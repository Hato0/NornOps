"use client";

import { createContext, useContext, useState, type ReactNode } from "react";

import type { IocEnrichItem } from "@/lib/api";

type IocSearchState = {
  input: string;
  items: IocEnrichItem[] | null;
  /** Per-query AI context toggle; server forces off when org lacks AI entitlement. */
  enableAi: boolean;
  setInput: (input: string) => void;
  setItems: (items: IocEnrichItem[] | null) => void;
  setEnableAi: (enableAi: boolean) => void;
  upsertItem: (item: IocEnrichItem) => void;
};

const IocSearchContext = createContext<IocSearchState | null>(null);

export function findCachedIoc(
  items: IocEnrichItem[] | null | undefined,
  value: string,
  type?: string | null,
): IocEnrichItem | null {
  if (!items?.length) return null;
  const normalizedValue = value.trim().toLowerCase();
  const normalizedType = type?.trim().toLowerCase() || null;
  return (
    items.find((item) => {
      const valueMatch = item.value.trim().toLowerCase() === normalizedValue;
      if (!valueMatch) return false;
      if (!normalizedType) return true;
      return item.type.trim().toLowerCase() === normalizedType;
    }) ?? null
  );
}

export function IocSearchProvider({ children }: { children: ReactNode }) {
  const [input, setInput] = useState("");
  const [items, setItems] = useState<IocEnrichItem[] | null>(null);
  const [enableAi, setEnableAi] = useState(true);

  function upsertItem(item: IocEnrichItem) {
    setItems((current) => {
      if (!current) return [item];
      const index = current.findIndex(
        (row) => row.type === item.type && row.value === item.value,
      );
      if (index < 0) return [item, ...current];
      const next = current.slice();
      next[index] = item;
      return next;
    });
  }

  return (
    <IocSearchContext.Provider
      value={{ input, items, enableAi, setInput, setItems, setEnableAi, upsertItem }}
    >
      {children}
    </IocSearchContext.Provider>
  );
}

export function useIocSearchState() {
  const state = useContext(IocSearchContext);
  if (!state) throw new Error("useIocSearchState must be used within IocSearchProvider");
  return state;
}
