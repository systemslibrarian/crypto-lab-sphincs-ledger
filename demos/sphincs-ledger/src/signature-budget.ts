/** Operational teaching model only; not a persistent signing-key counter. */
export const DRAFT_SIGNATURE_LIMIT = 1n << 24n;
export function assessSignatureBudget(total: bigint, independentlyManagedKeys: bigint) {
  if (total < 0n || independentlyManagedKeys < 1n) throw new Error('Use a nonnegative signature count and at least one independent key.');
  const perKey = (total + independentlyManagedKeys - 1n) / independentlyManagedKeys;
  const available = DRAFT_SIGNATURE_LIMIT * independentlyManagedKeys - total;
  const status = perKey > DRAFT_SIGNATURE_LIMIT ? 'exceeded' : perKey === DRAFT_SIGNATURE_LIMIT ? 'at-limit' : 'within-model-budget';
  return { perKey, remainingCapacity: available > 0n ? available : 0n, status } as const;
}
export function bindSignatureBudget(): void {
  const fields = ['budget-daily', 'budget-years', 'budget-keys'];
  const inputs = fields.map(id => document.getElementById(id) as HTMLInputElement);
  const output = document.getElementById('budget-result')!;
  const update = () => {
    if (inputs.some(input => input.value.trim() === '' || !input.checkValidity())) {
      output.textContent = 'Enter whole, nonnegative daily volume and positive years and independent key count.';
      return;
    }
    try {
      const [daily, years, keys] = inputs.map(input => BigInt(input.value));
      const total = daily * years * 365n;
      const { perKey, remainingCapacity, status } = assessSignatureBudget(total, keys);
      let verdict = 'Within this modeled budget; this does not authorize use of the draft profile.';
      if (status === 'exceeded') {
        verdict = 'Budget exceeded — shorten use or distribute workload across truly independent keys.';
      } else if (status === 'at-limit') {
        const unit = remainingCapacity === 1n ? 'signature' : 'signatures';
        verdict = remainingCapacity === 0n
          ? 'All modeled keys reach the limit. No capacity remains.'
          : `At least one key reaches the modeled limit. The keys below the limit can cover ${remainingCapacity.toLocaleString()} additional ${unit} in total.`;
      }
      output.textContent = `Model total: ${total.toLocaleString()} signatures. Assuming balanced distribution, each independent key receives up to ${perKey.toLocaleString()}. Draft limit: ${DRAFT_SIGNATURE_LIMIT.toLocaleString()} per key. ${verdict}`;
    } catch { output.textContent = 'Enter whole counts using digits only, without decimal points or exponent notation.'; }
  };
  for (const input of inputs) input.addEventListener('input', update);
  update();
}
