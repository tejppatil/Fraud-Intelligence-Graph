"use client";

import { useRouter } from "next/navigation";
import { useState } from "react";
import { Card, inputCls } from "@/components/ui";

export default function CaseSearchPage() {
  const router = useRouter();
  const [id, setId] = useState("");
  return (
    <Card title="Open a case">
      <form
        className="flex flex-wrap gap-2"
        onSubmit={(e) => {
          e.preventDefault();
          if (id.trim()) router.push(`/case/${encodeURIComponent(id.trim())}`);
        }}
      >
        <input
          className={`${inputCls} w-64`}
          placeholder="account id, e.g. A-004002"
          value={id}
          onChange={(e) => setId(e.target.value)}
        />
        <button
          type="submit"
          className="cursor-pointer rounded-md bg-[var(--color-accent)] px-3.5 py-1.5 text-sm font-semibold text-[#04121f] hover:brightness-110"
        >
          Open
        </button>
      </form>
      <p className="mt-3 text-xs text-[var(--color-muted)]">
        Or pick an account from the queue.
      </p>
    </Card>
  );
}
