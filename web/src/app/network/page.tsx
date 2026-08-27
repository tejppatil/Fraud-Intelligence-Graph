"use client";

import { useRouter } from "next/navigation";
import { useState } from "react";
import { Card, inputCls } from "@/components/ui";

export default function NetworkSearchPage() {
  const router = useRouter();
  const [id, setId] = useState("");
  return (
    <Card title="Expand a network">
      <form
        className="flex flex-wrap gap-2"
        onSubmit={(e) => {
          e.preventDefault();
          if (id.trim()) router.push(`/network/${encodeURIComponent(id.trim())}`);
        }}
      >
        <input
          className={`${inputCls} w-64`}
          placeholder="account id, e.g. A-004001"
          value={id}
          onChange={(e) => setId(e.target.value)}
        />
        <button
          type="submit"
          className="cursor-pointer rounded-md bg-[var(--color-accent)] px-3.5 py-1.5 text-sm font-semibold text-[#04121f] hover:brightness-110"
        >
          Expand
        </button>
      </form>
      <p className="mt-3 text-xs text-[var(--color-muted)]">
        Cross-modal expansion alternates edge types: money flow, then shared
        device or address, then money flow again.
      </p>
    </Card>
  );
}
