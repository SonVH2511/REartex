"use client";

import * as React from "react";

import { BinaryIcon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { FindingArtifactBinding } from "@/lib/types";

function fmtHex(v?: number): string {
  if (v === undefined || v === null) return "-";
  return `0x${v.toString(16)}`;
}

export function FindingArtifactPanel({ findingId }: { findingId: string }) {
  const [bindings, setBindings] = React.useState<FindingArtifactBinding[]>([]);

  React.useEffect(() => {
    let active = true;
    api.findingArtifacts(findingId).then((list) => {
      if (active) setBindings(list);
    });
    return () => {
      active = false;
    };
  }, [findingId]);

  if (bindings.length === 0) return null;

  return (
    <Card>
      <CardHeader className="pb-2">
        <CardTitle className="flex items-center gap-2 text-sm">
          <BinaryIcon className="size-4" /> {t("Bound binary artifact evidence")} ({bindings.length})
        </CardTitle>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        {bindings.map((b) => (
          <div key={b.id} className="rounded-md border p-3 text-xs">
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-semibold">{b.filename || `artifact-${b.artifact_id}`}</span>
              <Badge variant="outline">{b.role}</Badge>
              {b.symbol_name && <code className="rounded bg-muted px-1.5 py-0.5">{b.symbol_name}</code>}
              <span className="font-mono text-muted-foreground">
                VA {fmtHex(b.va)} · RVA {fmtHex(b.rva)} · Off {fmtHex(b.file_offset)}
              </span>
              {b.artifact_sha256 && (
                <span className="font-mono text-muted-foreground">SHA-256 {b.artifact_sha256.slice(0, 16)}…</span>
              )}
            </div>
            {b.note && <p className="mt-1 text-muted-foreground">{b.note}</p>}
            {b.excerpt && (
              <pre className="mt-2 max-h-48 overflow-auto rounded bg-muted p-2 font-mono text-xs whitespace-pre-wrap">
                {b.excerpt}
              </pre>
            )}
          </div>
        ))}
      </CardContent>
    </Card>
  );
}
