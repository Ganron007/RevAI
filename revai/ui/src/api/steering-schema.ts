import { z } from 'zod'

const optStr = z.string().nullish().transform((v) => v ?? '')

export const STEERING_LEVELS = ['L2-mid-run', 'L3-post-hoc'] as const
export type SteeringLevel = (typeof STEERING_LEVELS)[number]

/** One recorded analyst note. */
export const SteeringRecordSchema = z.object({
  note: optStr,
  level: optStr,
  at: optStr,
  sha: optStr,
})

export type SteeringRecord = z.infer<typeof SteeringRecordSchema>

/** GET /api/steer/<sha> — the recorded history plus latest and effective notes. */
export const SteeringHistorySchema = z.object({
  sha: optStr,
  history: z.array(SteeringRecordSchema).nullish().transform((v) => v ?? []),
  latest: optStr,
  effective: optStr,
  levels: z.array(z.string()).nullish().transform((v) => v ?? [...STEERING_LEVELS]),
})

export type SteeringHistory = z.infer<typeof SteeringHistorySchema>
