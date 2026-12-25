# Threat model

Threats, the controls that answer them, and tests that prove each control. Short version of plan sections 4 and 9.

[`compliance/controls.toml`](../../compliance/controls.toml) is the source of truth for status and for the full list of checks. A control below is enforced unless its row says otherwise. What a control does not cover is in the Gap column and in [limits](../limits.md).

**Design rule:** assume the model will be hijacked. Controls sit in server code and container settings, not in instructions to the model.

## Trust boundaries

```mermaid
flowchart LR
  subgraph trusted["Trusted: set by the operator"]
    config["Config files:<br/>policy, engagement, monitors, catalogs"]
    server["Server: mcp, net, watch"]
  end
  agent["MCP client and model<br/>(assumed hijackable)"]
  pages["Onion pages<br/>(hostile)"]
  config -- "read only" --> server
  agent -- "tool calls, checked against policy and budgets" --> server
  server -- "sanitized results, page text framed as untrusted" --> agent
  server -- "GET and HEAD, through Arti" --> pages
  pages -- "untrusted bytes" --> server
```

The model cannot change the config. The one way it adds to the scope is `declare`, inside the [`[agent_scope]`](../reference/engagement.md#agent-declared-scope-agent_scope) limits.

## Scope

| In scope |
|---|
| Traffic that leaves outside Arti, or a name resolved locally |
| A leaked URL, onion address or watch term |
| Hostile page text that reaches the model outside the untrusted frame |
| A bypass of the access policy, an engagement gate or a budget |
| A way past the `[agent_scope]` limits of a `declare` |
| Weaker container isolation, state encryption or release files |

| Out of scope |
|---|
| Weaknesses of the Tor network |
| A global traffic observer |
| A kernel or Docker escape |
| A compromised host |
| A compromise of Arti itself |
| An MCP client that ignores the server's output framing |
| The content of onion sites |

To report a finding, see [`SECURITY.md`](../../SECURITY.md).

## Infrastructure

| Threat | Controls | Proof (examples) | Gap |
|---|---|---|---|
| Traffic leaves outside Arti, or a name is resolved locally | NET-01, NET-03, NET-04, NET-05 | `no_code_resolves_a_name`, `no_code_reads_a_proxy_environment_variable`, `tests/leak/run.sh` and `tests/leak/negative.sh` (both by hand) | |
| Arti or `net` is down and another path is tried | NET-04, NET-09, CTR-02 | `when_arti_is_down_net_gives_the_same_typed_status`, `a_proxy_that_is_down_gives_a_typed_status_every_time` | |
| Another host process reaches the proxy or reads state | NET-02, CTR-01 | `scripts/check-compose.py` | |
| A hostile site exhausts resources | REQ-04, POL-03 | `gzip_bomb_is_refused`, `slow_drip_is_cut_by_the_deadline`, `a_session_over_the_request_budget_is_refused_without_dialing` | |
| A site redirects to clearnet or an unlisted onion | REQ-03 | `a_redirect_to_clearnet_is_refused_and_not_dialed` | |
| A phishing clone of a listed site | REQ-01 | `lookalike_prefix_threshold`, `allowlist_membership_and_lookalikes_are_reported` | |
| A bad crate, image or build step | SUP-01, SUP-02, SUP-03 | `scripts/check-banned-deps.sh`, CI job `deny`, `scripts/check-dockerfiles.sh`, `scripts/check-arti-lock.py` | |
| An unsigned or unproven release | SUP-04, SUP-05 | `.github/workflows/release.yml`, `.github/workflows/verify-release.yml`, `scripts/release-compose-test.sh` | No SLSA level is claimed. |
| An edited compose file opens a leak | CTR-02, CTR-09, NET-01 | `each_removed_control_fails_exactly_its_item`, `tests/container/negative.sh`, `scripts/check-compose.py` | A compromised process can lie to the start-up check. |
| A compromised fetcher moves further | CTR-03, CTR-04, DAT-01 | `scripts/check-seccomp.py`, `tests/seccomp/enforce.sh`, `tests/image-scan/negative.sh` | The `amd64` seccomp lists are derived from `arm64`. The `net` profile, which does TLS, was not recorded on a successful TLS session. All four profiles allow `execve`, which the container start needs. |
| A parser bug in `mcp` writes a file or reads outside its folders | CTR-06 (needs a kernel with Landlock ABI 3 or newer) | `a_required_sandbox_that_is_not_enforced_stops_the_start`, `tests/seccomp/start-mcp.sh` | On an older kernel or under gVisor the server still runs, unless `ONION_SANDBOX_REQUIRE=1`. |
| A kernel bug reached from the page parser | CTR-07 (opt-in) | `scripts/check-compose.py`, `scripts/compose-check-test.sh` | gVisor covers `mcp` and `watch` only, and needs `runsc --host-uds=open`. See [limits](../limits.md#network-and-privacy). |
| A compose edit breaks rootless Docker or needs host namespaces | CTR-08 | `scripts/check-compose.py`, `scripts/compose-check-test.sh` | |
| Something else writes the state volume | MON-01 | `scripts/check-compose.py`, `tests/seccomp/enforce-watch.sh` | Checked on the compose file. `mcp` can read a copy of the key, so it can decrypt the state and cannot write it. Error-while-writing and sealed-index paths are not recorded in its seccomp profile. |
| An old build with known flaws keeps running | CTR-05 | `staleness_limits_hold_on_both_sides_for_every_tool` | |

## LLM and agent

| Threat | Controls | Proof (examples) | Gap |
|---|---|---|---|
| Page text carries instructions (indirect prompt injection) | LLM-01, LLM-02 | `every_fixture_is_framed_and_clean`, `hostile_pages_stay_inside_the_frame_through_the_whole_tool`, `fake_end_marker_cannot_close_the_block` | The frame is a convention. A client can ignore it. |
| Page text steers other tools in the session | LLM-10 | `scripts/check-plugin-test.sh` | The server cannot make a client use the analyst agent, and its tool list was not tested end to end. |
| Markup, hidden characters or escape codes in output | LLM-01 | `property_output_is_clean_and_idempotent`, `invisible_characters_table` | |
| A client does not honor the untrusted marks | `sealed` output mode (no control id) | `sealed_mode_returns_typed_fields_and_no_network_text` | Opt-in. |
| A hijacked agent leaks data in a URL or query | LLM-03, POL-01 | `seeded_known_secret_formats_are_refused`, `refused_requests_never_dial` | The scanner is rule-based. |
| The agent follows a page link on its own | LLM-06 | `page_links_are_listed_and_never_followed` | |
| A poisoned or changed tool definition | LLM-04, SUP-05 | `tool_names_and_descriptions_are_static_literals`, `manifest_hash_matches_committed_value`, `prompts_hash_matches_committed_value` | The tool manifest hash does not cover the prompts. |
| Excessive agency: writes, config changes, credentials | POL-05, REQ-02 | `all_tools_are_read_only_and_non_destructive`, `production_code_never_writes_a_file` | `declare` adds a session subject in memory (rows below). |
| A client auto-allows a tool because it says `readOnlyHint` | POL-01, POL-04, MCP-09, ENG-06, ENG-07 | `the_tool_annotations_on_the_wire_match_what_each_tool_does` | The hint is not a gate. A `declare` passes such a client with no question. |
| A bad request leaks text or fills a log | MCP-01, MCP-04, MCP-07, MCP-10 | `bad_arguments_are_a_typed_tool_error_in_both_eras_and_echo_nothing`, `every_undeclared_method_is_32601_with_one_fixed_message` | |
| A cancelled call keeps its dial or budget | MCP-02 | `a_cancelled_fetch_stops_closes_its_connection_and_is_charged_as_a_failed_call` | |
| The resource list changes with other requests | MCP-03, LLM-04 | `resources_list_is_three_static_documents_and_an_unknown_uri_is_not_found`, `an_evidence_fetch_adds_a_link_and_never_changes_the_resource_list` | |
| A client adds fields to widen an approval | MCP-08, POL-04 | `a_reply_with_a_field_the_form_did_not_ask_for_is_a_decline` | |
| A model asks for a host that is not allowed | POL-01 | `default_policy_is_strict_with_empty_allowlist`, `decide_matrix_mode_by_host_by_port`, `open_mode_needs_explicit_flag` | |
| A model or page talks a person into an approval, or approves itself | POL-04 | `the_prompt_for_a_fixed_host_is_exactly_the_facts`, `no_tool_argument_approves_a_host`, `a_forged_retry_cannot_approve_a_host` | A hostile client can answer for the person. See [limits](../limits.md#guards). |
| An `open` mode policy ships by accident | POL-01 | `scripts/check-open-mode.py`, `scripts/open-mode-check-test.sh` | Rust test files are not read. |
| A hunt excerpt carries instructions or fakes the end of its block | LLM-01, LLM-02, LLM-05 | `excerpts_are_framed_with_a_fresh_nonce_per_call`, `a_page_with_a_fake_end_marker_cannot_close_an_excerpt_frame`, `the_framed_record_wraps_the_excerpt_and_the_tags_and_changes_nothing_else` | |
| A search title or snippet carries instructions | LLM-01, LLM-02, LLM-04 | `hostile_titles_and_snippets_stay_in_the_frame_and_are_sanitized`, `sealed_output_holds_no_network_text` | |
| A search query leaks private text to an engine | LLM-03 | `a_query_that_looks_like_a_secret_is_refused_before_any_connection`, `the_audit_line_of_a_search_holds_counts_and_no_text` | The engine sees every query that passes. Ahmia is on by default outside `strict`. |
| A person name, honeytoken or internal name goes to an engine or a site | ENG-04, LLM-03 | `a_query_is_held_for_every_spelling_the_hunt_matcher_finds_and_for_no_longer_word`, `a_url_with_a_protected_term_is_held_before_any_connection`, `property_no_term_reaches_a_destination_beyond_its_class` | Terms match whole words. A surname alone or a typo passes. |
| Injection spans pass through | LLM-05, LLM-14 | `rescanning_the_withheld_text_of_every_hostile_corpus_attack_is_clean`, `a_hostile_excerpt_is_never_shown`, `fetch_text_mode_tags_signals_and_withholds_nothing` | The scanner can be evaded. `onion_fetch` tags and withholds nothing. See [limits](../limits.md#guards). |
| Poisoned long-lived state | LLM-08 | `the_state_log_holds_only_typed_records_and_no_text_of_the_page` | The outbox holds page text. No tool reads it. |
| A page fills the local index with hostile text or exhausts memory | DAT-05 | `caps_refuse_the_add_and_leave_the_index_as_it_was`, `hostile_text_and_queries_never_panic_and_words_stay_in_bounds`, `every_cut_and_every_flipped_byte_is_refused` | A page can plant words that rank it high. |
| Planted false claims are reported as fact | VER-01, VER-02 | `an_unknown_source_is_f_and_nothing_is_ever_a_or_one`, `copied_text_counts_once`, `a_claim_that_the_check_does_not_prove_never_makes_a_group` | A hostile operator can avoid the grouping rules. |
| A model steers a question for a person hunt | POL-04, ENG-02 | `a_person_run_asks_nothing_and_is_tagged_person_run` | No question is asked. The run is tagged. |
| A model hunts for something not listed, or for a person | ENG-01, ENG-02, ENG-03 | `free_text_in_place_of_a_subject_id_is_refused_before_anything_runs`, `an_unknown_subject_a_wrong_kind_and_a_wrong_intent_are_refused`, `a_hunt_changes_neither_the_engagement_file_nor_the_config_folder` | The agent may declare a subject inside `[agent_scope]`. |
| A page puts text into the audit trail or a report through `declare` | LLM-09, LLM-11, ENG-07 | `a_subject_declared_line_holds_ids_codes_a_depth_and_a_mac_prefix_only`, `a_forged_declared_line_with_a_value_shows_none_of_it`, `the_sealed_copy_is_never_on_the_mcp_channel_in_a_report_or_in_stix` | A holder of the state key can open the sealed copies. |
| An agent declares with a false reason, parent or finding id | ENG-07, LLM-11 | `the_finding_set_keeps_the_newest_thousand_and_nothing_more`, `the_report_lists_every_declared_subject_with_its_provenance` | A false `why` is shown as the agent's claim. |
| A page steers a `declare` to a new host or past the session | ENG-06, POL-01, POL-02, POL-05 | `a_declared_onion_address_is_never_dialed`, `watch_never_reads_the_session_set` | |
| A page steers many declares | ENG-06, POL-03 | `max_per_24h_is_a_rolling_window_to_the_second`, `declare_cap_holds_under_parallel_calls` | Counts live in memory. A restart resets them. |
| A subject id or label leaks a term | ENG-05 | `known_answers_of_the_derivation`, `the_status_shows_the_opaque_id_and_never_the_label` | A caller can see which subjects and kinds exist. |
| A hunt result repeats a person's name or a password | ENG-02, ENG-03 | `person_excerpts_show_no_listed_form_of_the_name`, `credential_exposure_returns_a_masked_sample_and_never_a_password` | Nicknames and spelling variants stay. See [limits](../limits.md#coverage). |

## Audit and accountability

| Threat | Controls | Proof (examples) | Gap |
|---|---|---|---|
| An audit line is edited, removed or reordered | AUD-01 | `one_edited_line_fails_and_names_the_line`, `an_edit_at_the_end_is_caught_by_the_head_line` | |
| The log does not say which config ran | AUD-02, AUD-04 | `start_event_binds_policy_manifest_images_and_build_time`, `a_bad_image_digest_stops_the_start_and_is_not_echoed` | |
| A report is written by a model, or carries page text, a link or HTML | LLM-09 | `the_tool_takes_two_fixed_words_and_refuses_everything_else`, `a_forged_trail_with_hostile_values_shows_none_of_them`, `the_markdown_has_no_link_image_html_url_or_address` | A trail rebuilt end to end passes. Use `audit-verify --head` with a head from outside. A report is not proof that the server did what it lists. |
| A log line leaks a URL, address or page text | DAT-03 | `no_host_path_url_query_or_page_text_reaches_stderr` | |
| Watcher state is read, changed, moved or replayed | DAT-04 | `a_flipped_bit_in_any_field_of_any_record_is_caught_at_that_record`, `a_record_moved_to_another_engagement_fails_the_tag_even_under_the_same_root_and_salt`, `purge_removes_the_records_and_keys_and_touches_nothing_else` | A cut or rollback is seen only with an anchor. The outbox is plain text. |
| Watcher data is kept too long, or deleted by mistake | DAT-06 | `data_older_than_the_retention_goes_and_data_of_exactly_that_age_stays`, `the_whole_state_goes_one_second_after_the_end_plus_the_retention`, `the_clock_is_verified_only_by_a_recent_canary_pass_and_a_time_after_the_build` | Only a `watch` run deletes. See [limits](../limits.md#state-and-retention). |
| A failed search is read as "nothing there" | AUD-03, AUD-05, AUD-06 | `the_two_empty_answers_differ_in_every_field_a_caller_reads`, `a_hunt_with_nothing_read_is_could_not_look_and_never_nothing_found` | A hunt does not detect a CAPTCHA or login wall. |

## Misuse

| Threat | Controls | Proof (examples) | Gap |
|---|---|---|---|
| A monitor runs outside its engagement, hosts or budgets | MON-02 | `a_denylisted_source_is_refused_before_the_network`, `a_link_on_a_page_is_never_followed_even_to_an_allowed_host`, `an_engagement_that_ends_during_a_run_stops_it_before_the_next_source` | |
| A monitor polls at fixed times or in a burst | MON-04 | `property_no_seed_breaks_a_gap_the_budget_or_the_downtime_rule` | |
| The watcher puts a host, term or raw text into a log or outbox | MON-05 | `the_outbox_holds_only_sanitized_and_redacted_text` | |
| Stalking, doxxing or profiling a person | ENG-01, ENG-02, ENG-03 | `fixed_limit_person_location_is_refused_in_every_mode`, `a_declared_organization_does_not_satisfy_the_person_rule`, `a_monitor_that_needs_a_person_per_run_cannot_run_unattended` | |
| Collecting leaked credentials | DAT-02, REQ-05 | `standard_is_the_default_and_the_levels_differ`, `the_policy_level_is_a_floor_the_call_cannot_lower` | Redaction misses some forms. See [rates](../measurements.md#redaction-miss-rates). |
| Reading a known abuse site | POL-02, POL-06, POL-07 | `the_default_is_tag_and_a_listed_host_is_read_and_tagged`, `a_denied_host_is_refused_and_the_proxy_is_never_dialed`, `denylisted_hosts_are_dropped_before_the_model_sees_them_and_counted` | The default is `tag`. The list is third-party data. |
| A hostile certificate, or the TLS check skipped elsewhere | VER-04, NET-07 | `hostile_certificate_text_cannot_leave_its_block`, `the_certificate_verifier_is_replaced_only_by_the_probe`, `nothing_is_sent_after_the_handshake` | |
| A site publishes its own key and passes as another operator | VER-03, VER-06 | `a_good_site_without_a_pin_is_self_consistent_and_shows_the_fingerprint_to_pin`, `a_pin_the_operator_set_decides_between_pinned_match_and_a_key_that_differs` | An old signed list can be replayed for up to 14 days. |
| Forged, replayed or hostile OMG files | VER-05, VER-06, VER-07 | `bad_signatures_are_refused`, `exactly_one_signature_is_allowed`, `every_known_false_file_holds_the_level_at_unverified_and_says_why` | |
| A mirror list makes the server fetch hosts nobody chose | VER-08, VER-09 | `a_mirror_that_policy_does_not_list_is_not_dialed_in_any_mode`, `a_list_with_a_hundred_names_makes_four_fetches_and_says_the_rest_were_not_checked` | One operator with one key passes as consistent. |
| A mirror hides a wallet from the comparison | VER-08, VER-09 | `a_compressed_root_page_over_its_cap_cannot_hide_a_wallet` | A mirror can make its root page unreadable. |
| Hostile text on a mirror's root page | VER-09, LLM-01, LLM-05 | `hostile_page_text_never_reaches_the_result_or_the_audit_trail` | |

## Known gaps

- An agent with shell access on the host can edit `policy.toml` and `engagement.toml`. The server cannot stop it. `onion_status` shows the file hashes. Add a deny rule for the config folder in your client settings.
- A hijacked agent that can call `onion_hunt` can declare subjects inside the `[agent_scope]` limits. This is by design ([agent-declared scope](../../plans/AGENT_DECLARED_SCOPE.md)). Narrow it with `kinds`, `modes` and the caps, or set `enabled = false`.
