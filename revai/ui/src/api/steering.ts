import { raw } from './client'
import {
  SteeringHistorySchema,
  type SteeringHistory,
  type SteeringLevel,
} from './steering-schema'

export async function getSteering(sha: string): Promise<SteeringHistory> {
  const data = await raw(`/api/steer/${sha}`)
  return SteeringHistorySchema.parse(data)
}

/**
 * Record an analyst steering note (L2 mid-run directive or L3 post-hoc note).
 *
 * The note is CONTEXT for the analysis: it may redirect where the analysis
 * looks, and it can never set a verdict, skip a stage or bypass a gate. The
 * UI says so, because a steering surface that looks like a command surface
 * will be used as one.
 */
export async function postSteering(
  sha: string,
  note: string,
  level: SteeringLevel = 'L3-post-hoc',
): Promise<SteeringHistory> {
  const data = await raw(`/api/steer/${sha}`, {
    method: 'POST',
    body: JSON.stringify({ note, level }),
  })
  return SteeringHistorySchema.parse(data)
}
