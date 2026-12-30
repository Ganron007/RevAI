import { describe, expect, it } from 'vitest'
import { STAGE_LABELS, STAGE_ORDER } from '../api/schema'

describe('STAGE_ORDER contract (v4.0.0)', () => {
  it('excludes retired legacy publish and includes all active optional stages', () => {
    expect(STAGE_ORDER as readonly string[]).not.toContain('publish')
    expect(STAGE_ORDER).toContain('decoder_verify')
    expect(STAGE_ORDER).toContain('artifact_gen')
    expect(STAGE_ORDER).toContain('behavioural_model')
    expect(STAGE_ORDER).toContain('depth')
    for (const s of STAGE_ORDER) {
      expect(STAGE_LABELS[s]).toBeTruthy()
    }
  })
})
