import Image from "next/image";
import { WrenchIcon } from "lucide-react";

import { cn } from "@/lib/utils";

// Host images are normalized PNGs. Paths and user-defined names never become URLs.
const marks = {
  ida: ["ida.ico", "#d89962"],
  ghidra: ["ghidra.png", "#e3453d"],
  rizin: ["rizin.ico", "#e6a121"],
  radare2: ["radare2.ico", "#8797b1"],
  "llvm-binutils": ["llvm.png", "#779bd2"],
  die: ["die.ico", "#efa525"],
  dnspy: ["dnspy.ico", "#98a8b8"],
  ilspy: ["ilspy.ico", "#6098ce"],
  jadx: ["jadx.png", "#ae67de"],
  upx: [null, "#29a585"],
  yara: ["yara-x.png", "#ec904e"],
  python: ["python.ico", "#438cc7"],
  sage: ["sage.svg", "#6565e3"],
  wsl_python: ["wsl.png", "#288fe0"],
} as const;

export type ToolIcon = { source?: "executable" | "folder" | "jar"; image?: string; custom?: string };

export function toolMark(adapter: string, path = "", icon?: ToolIcon) {
  const executable = path.split(/[\\/]/).pop()?.toLowerCase() ?? "";
  let id = adapter;
  if (adapter === "ilspy" && executable.startsWith("dnspy")) id = "dnspy";
  if (adapter === "rizin" && /^(radare2|r2)(\.|$)/.test(executable)) id = "radare2";
  const [file, tint] = Object.hasOwn(marks, id) ? marks[id as keyof typeof marks] : [null, "#8895a7"];
  const png = icon?.custom || icon?.image;
  const src = png?.startsWith("data:image/png;base64,") ? png : file ? `/tool-icons/${file}` : undefined;
  return { id, src, tint };
}

export function ToolMark({ mark, small = false }: { mark: ReturnType<typeof toolMark>; small?: boolean }) {
  return (
    <span
      aria-hidden="true"
      className={cn("inline-flex shrink-0 items-center justify-center", small ? "size-5" : "size-10 rounded-xl ring-1 ring-inset ring-foreground/5")}
      style={small ? undefined : { backgroundColor: `${mark.tint}10` }}
    >
      {mark.src ? (
        <Image
          unoptimized
          alt=""
          src={mark.src}
          draggable={false}
          width={small ? 18 : 28}
          height={small ? 18 : 28}
          className={cn("object-contain", small ? "size-[18px]" : "size-7", mark.src === "/tool-icons/radare2.ico" && "dark:invert")}
        />
      ) : mark.id === "upx" ? (
        <span className={cn("font-black italic tracking-tighter text-emerald-700 dark:text-emerald-400", small ? "text-[9px]" : "text-sm")}>UPX</span>
      ) : (
        <WrenchIcon className={small ? "size-4" : "size-5"} />
      )}
    </span>
  );
}
