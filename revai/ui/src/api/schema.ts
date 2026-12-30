import { z } from 'zod'

/** Accept JSON null as well as undefined for optional scalars. */
const optStr = z.string().nullish()
const optBool = z.boolean().nullish()
const optNum = z.number().nullish()

export const SampleSchema = z
  .object({
    sha256: z.string(),
    sha_short: optStr,
    display_name: optStr,
    project_name: optStr,
    group: optStr,
    date_bucket: optStr,
    file_type: optStr,
    os: optStr,
    arch: optStr,
    bits: optNum,
    staged_at: optStr,
    sample_path: optStr,
    pipeline_mode: optStr,
    verdict: optStr,
    family_guess: optStr,
    score: optNum,
    run_status: optStr,
    hitl_pending: optNum,
    error: optStr,
  })
  .passthrough()

export type Sample = z.infer<typeof SampleSchema>

export const EvidenceFileSchema = z
  .object({
    path: z.string(),
    size: z.number(),
    stage: z.string(),
    ext: z.string(),
    mtime: optNum,
    curated: z.boolean().optional(),
    kind: optStr,
  })
  .passthrough()

export type EvidenceFile = z.infer<typeof EvidenceFileSchema>

export const OrchToolSchema = z
  .object({
    tool: optStr,
    stage: optStr,
    status: optStr,
    skipped: optBool,
    reason: optStr,
    rc: optNum,
    duration_s: optNum,
    started_at: optStr,
    finished_at: optStr,
    line: optStr,
    detail: optStr,
  })
  .passthrough()

export const OrchLiveSchema = z
  .object({
    sha: z.string(),
    status: z.string(),
    running: z.boolean(),
    current: optStr,
    current_tool: optStr,
    current_stage: optStr,
    tools: z.array(OrchToolSchema).nullish().transform((v) => v ?? []),
    log_tail: z.array(z.string()).nullish().transform((v) => v ?? []),
    task_log_tail: z.array(z.string()).nullish().transform((v) => v ?? []),
    task_id: optStr,
    task_status: optStr,
    truly_green: optBool,
    quality_green: optBool,
    all_green: optBool,
    quality_issues: z
      .array(z.union([z.string(), z.record(z.string(), z.unknown())]))
      .nullish()
      .transform((v) =>
        (v ?? []).map((x) => (typeof x === 'string' ? x : JSON.stringify(x))),
      ),
    quality_checks: z
      .record(
        z.string(),
        z
          .object({
            ok: optBool,
            source: optStr,
            chars: optNum,
            label: optStr,
          })
          .passthrough(),
      )
      .nullish()
      .transform((v) => v ?? {}),
    planner_model: optStr,
    judgment_model: optStr,
    deep: z
      .object({
        checklist_ok: optBool,
        sql_deep_ok: optBool,
        successful_tool_calls: z.unknown().optional(),
        verdict: optStr,
        engine: optStr,
      })
      .passthrough()
      .nullish()
      .transform((v) => v ?? {}),
    stages_run: z.array(z.string()).nullish(),
    elapsed_s: optNum,
    artifacts: z.record(z.string(), z.boolean()).nullish(),
    winre: z
      .object({
        logs_root: optStr,
        root_present: optBool,
        pack_present: optBool,
        source: optStr,
        dns: optNum,
        http: optNum,
        sni: optNum,
        dropped: optNum,
        files_created_written: optNum,
        frida_decoded_paths: optNum,
        unpack_artifact: optStr,
        corroboration_enabled: optBool,
        section_enabled: optBool,
        section_renders: optBool,
        // RC-69 (2026-11-11): the snapshot-gate card + the restore-required UX.
        restore_required: optBool,
        gate: z
          .object({
            mode: optStr,
            marker: optBool,
            ledger_clean: optBool,
            last_action: optStr,
            blocked: optBool,
            reason: optStr,
            error: optStr,
            vm_state: z
              .object({ last_action: optStr, detail: optStr })
              .partial()
              .nullish(),
          })
          .passthrough()
          .nullish(),
        run: z
          .object({
            state: optStr,
            rc: optNum,
            duration_s: optNum,
            pack_present: optBool,
            error: optStr,
            restore_required: optBool,
            restore_hint: optStr,
            clock: z
              .object({ ok: z.boolean(), skew_s: optNum, warn: z.boolean(), detail: optStr })
              .partial()
              .nullish(),
          })
          .passthrough()
          .nullish(),
        available: z
          .object({ ok: z.boolean(), reason: optStr })
          .partial()
          .nullish(),
      })
      .passthrough()
      .nullish(),
    audit_meta: z
      .object({
        verdict: optStr,
        score: optNum,
        all_green: optBool,
        reviewer_is_independent: optBool,
        reviewer_model: optStr,
        relocated_total: optNum,
        supported_total: optNum,
        violations_total: optNum,
        insufficient_total: optNum,
        claims_total: optNum,
        depth_status: optStr,
        key_artifacts: z.array(z.string()).optional(),
      })
      .passthrough()
      .nullish(),
  })
  .passthrough()

export type OrchLive = z.infer<typeof OrchLiveSchema>

export const StageResultSchema = z
  .object({
    ok: z.boolean(),
    sha256: optStr,
    family: optStr,
    error: optStr,
    sample_path: optStr,
    project_name: optStr,
  })
  .passthrough()

export const BrowseSchema = z.object({
  dirs: z.array(
    z.object({
      path: z.string(),
      n_files: optNum,
      files: z
        .array(
          z
            .object({
              name: z.string(),
              is_dir: z.boolean().optional(),
              size: optNum,
            })
            .passthrough(),
        )
        .nullish()
        .transform((v) => v ?? []),
    }),
  ),
  upload: z
    .object({
      dropbox: optStr,
      note: optStr,
      commands: z.record(z.string(), z.string()).optional(),
    })
    .passthrough()
    .nullish(),
})

export type BrowsePayload = z.infer<typeof BrowseSchema>

export const HitlPendingSchema = z
  .object({
    sha: optStr,
    pending_count: z.number().nullish().transform((v) => v ?? 0),
    pending: z
      .array(
        z
          .object({
            address: optNum,
            new_name: optStr,
            comment: optStr,
            confidence: optNum,
            hitl_status: optStr,
          })
          .passthrough(),
      )
      .nullish()
      .transform((v) => v ?? []),
    overall_confidence: optNum,
    error: optStr,
  })
  .passthrough()

export type HitlPending = z.infer<typeof HitlPendingSchema>

export const LlmSettingsSchema = z
  .object({
    llm_model: optStr,
    llm_api_url: optStr,
    llm_api_key: optStr,
    llm_api_key_set: z.boolean().optional(),
    llm_reasoning: optStr,
    reviewer_model: optStr,
    reviewer_api_url: optStr,
    reviewer_api_key: optStr,
    reviewer_api_key_set: z.boolean().optional(),
    reviewer_is_independent: z.boolean().optional(),
    product_mode: optStr,
    run_config: z
      .object({
        profile: optStr,
        depth_profile: optStr,
        depth_full_max_steps: optNum,
        depth_ceiling_seconds: optNum,
        stage_retries: optNum,
        tool_retries: optNum,
        timeout_scale: optNum,
        recursion_limit: optNum,
        deep_max_steps: optNum,
        retry_transient_only: optBool,
        budget_warnings: optBool,
        redundant_nudge: optBool,
        hallucination_check: optBool,
        failure_taxonomy: optBool,
        agentic_recovery: optBool,
        emulation_oracle: optBool,
        unpack_pass: optBool,
        deobfuscation_pass: optBool,
        artifact_gen: optBool,
        decoder_verify: optBool,
        // Plan #8/#20 (2026-11-07): the behavioural model, the domain-graph
        // capability substrate and the domain-graph deep-dive phase.
        behavioural_model: optBool,
        domain_graph: optBool,
        deep_dive_graph: optBool,
        deep_dive_graph_max_steps: optNum,
        recovery_max_funcs: optNum,
        recovery_tier_cap: optNum,
        winre_dynamic: optBool,
        winre_logs: optStr,
        winre_run: optBool,
        ti_enrich: optBool,
        depth: optBool,
        hitl_verdict: optBool,
      })
      .optional(),
    // Optional dynamic companion (WinRE) — non-secret; key is a path only.
    winre_enabled: optBool,
    flare_host: optStr,
    flare_user: optStr,
    flare_ssh_port: optNum,
    flare_ssh_key: optStr,
    winre_logs: optStr,
    winre_mode: optStr,
    winre_window: optNum,
    winre_adaptive: optBool,
    winre_pesieve: optBool,
    winre_agentic_dbg: optBool,
    winre_snapshot_gate: optStr,
    winre_llm_source: optStr,
    winre_available: z
      .object({ ok: z.boolean(), reason: optStr })
      .partial()
      .optional(),
  })
  .passthrough()

export type LlmSettings = z.infer<typeof LlmSettingsSchema>

export type RunConfig = NonNullable<LlmSettings['run_config']>

export const PipelineStageSchema = z
  .object({
    id: z.string(),
    label: z.string(),
    script: optStr,
    num: optNum,
    title: optStr,
    desc: optStr,
    long_desc: optStr,
    artifacts: z.array(z.string()).nullish().transform((v) => v ?? []),
    deps: z.array(z.string()).nullish().transform((v) => v ?? []),
    dir: optStr,
  })
  .passthrough()

export const PipelineMapSchema = z
  .object({
    version: optStr,
    stages: z.array(PipelineStageSchema).nullish().transform((v) => v ?? []),
    gates: z.record(z.string(), z.string()).nullish().transform((v) => v ?? {}),
    product_mode: optStr,
    planner_model: optStr,
    dropbox: optStr,
  })
  .passthrough()

export type PipelineMap = z.infer<typeof PipelineMapSchema>
export type PipelineStage = z.infer<typeof PipelineStageSchema>

export const STAGE_ORDER = [
  'intake',
  'quick_scan',
  'winre_dynamic',
  'deep_dive',
  'decoder_verify',
  'function_recovery',
  'artifact_gen',
  'yara_gen',
  'behavioural_model',
  'correlate',
  'audit',
  'depth',
] as const

export const STAGE_LABELS: Record<string, string> = {
  intake: 'Intake',
  quick_scan: 'Quick Scan',
  winre_dynamic: 'WinRE',
  deep_dive: 'Deep Dive',
  decoder_verify: 'Decoder Verify',
  function_recovery: 'Function Recovery',
  artifact_gen: 'Artifact Gen',
  yara_gen: 'YARA',
  behavioural_model: 'Behavioural Model',
  correlate: 'Section',
  audit: 'Audit',
  depth: 'Depth',
  check_quality: 'Quality',
}
