export interface VariantEntry {
  index: number;
  file: string;
  hash: string;
}

export class VariantSelector {
  private lastIndex = -1;
  private useCounts = new Map<number, number>();

  select(variants: VariantEntry[]): VariantEntry {
    if (variants.length === 0) throw new Error("no variants available");
    if (variants.length === 1) return variants[0]!;

    // Weighted random: prefer least-used variants, never repeat the last one
    const candidates = variants.filter((v) => v.index !== this.lastIndex);
    const pool = candidates.length > 0 ? candidates : variants;

    const minUse = Math.min(
      ...pool.map((v) => this.useCounts.get(v.index) ?? 0)
    );
    const leastUsed = pool.filter(
      (v) => (this.useCounts.get(v.index) ?? 0) === minUse
    );

    const chosen = leastUsed[Math.floor(Math.random() * leastUsed.length)]!;

    this.lastIndex = chosen.index;
    this.useCounts.set(chosen.index, (this.useCounts.get(chosen.index) ?? 0) + 1);

    return chosen;
  }

  get executionCount(): number {
    let total = 0;
    for (const c of this.useCounts.values()) total += c;
    return total;
  }
}
