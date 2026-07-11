import type { Clock } from "../../src/time.ts"

export class FakeClock implements Clock {
  private currentMs: number

  constructor(currentMs: number) {
    this.currentMs = currentMs
  }

  nowMs(): number {
    return this.currentMs
  }

  advanceBy(milliseconds: number): void {
    this.currentMs += milliseconds
  }
}
