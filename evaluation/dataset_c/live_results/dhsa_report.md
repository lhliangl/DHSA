# DHSA Unified Report — Live DHSA — Dataset C — CorpPortal

Evaluator SHA-256: `a2a9effe0aaad6aaac72dda623b423fc854fde3e518992132036743c08696979`

## 1. HTTP–SQL Attribution

| Role | Requests | Matched Pairs | Unattributed SQL | Ambiguous SQL |
| --- | --- | --- | --- | --- |
| admin | 41 | 53 | 0 | 0 |
| alice | 41 | 54 | 0 | 0 |
| bob | 41 | 51 | 0 | 0 |

## 2. Structural URL Deduplication

- Total URLs: `123` | Distinct structural keys: `79` | Exact duplicates: `42` | Structural collisions: `2`

## 3. Role-Based Resource Inference (RBP)

| Role | Exclusive Endpoints | Filtered Zero-SQL |
| --- | --- | --- |
| admin | 35 | 0 |
| user | 33 | 1 |

## 4. User-Based Resource Inference (UBP)

- Inferred cross-user HTTP↔SQL associations: `1` (parameter keys: `id`)
- Legacy hardcoded (`user_id`/`userid`) matches: `0`

## 5. Four-Paradigm Binary Comparison (N = 30, 105 scenario observations)

| Paradigm | TP | FP | FN | Precision | Recall | Attack Reqs (+Feedback) |
| --- | --- | --- | --- | --- | --- | --- |
| RespSim | 30 | 2 | 0 | 93.8% | 100.0% | 31 (+0) |
| Feedback | 15 | 1 | 15 | 93.8% | 50.0% | 31 (+0) |
| SQL-Text | 30 | 2 | 0 | 93.8% | 100.0% | 31 (+0) |
| DHSA | 30 | 0 | 0 | 100.0% | 100.0% | 31 (+0) |


Note: 74 of 105 live observations are not mapped to ground-truth units and are excluded from metrics.

Scenario-level (observation) metrics are retained in `dhsa_report.json` under `stages.paradigm_comparison.metrics`.
### HPEV (15)

| Paradigm | TP | FP | FN | Precision | Recall | Attack Reqs (+Feedback) |
| --- | --- | --- | --- | --- | --- | --- |
| RespSim | 15 | 2 | 0 | 88.2% | 100.0% | 0 (+0) |
| Feedback | 7 | 1 | 8 | 87.5% | 46.7% | 0 (+0) |
| SQL-Text | 15 | 2 | 0 | 88.2% | 100.0% | 0 (+0) |
| DHSA | 15 | 0 | 0 | 100.0% | 100.0% | 0 (+0) |

### VPEV (15)

| Paradigm | TP | FP | FN | Precision | Recall | Attack Reqs (+Feedback) |
| --- | --- | --- | --- | --- | --- | --- |
| RespSim | 15 | 2 | 0 | 88.2% | 100.0% | 0 (+0) |
| Feedback | 8 | 1 | 7 | 88.9% | 53.3% | 0 (+0) |
| SQL-Text | 15 | 2 | 0 | 88.2% | 100.0% | 0 (+0) |
| DHSA | 15 | 0 | 0 | 100.0% | 100.0% | 0 (+0) |

## 6. Incremental Evidence Ablation (N = 30, 105 scenario observations)

| Step | TP | FP | FN | Precision | Recall | Attack Reqs (+Feedback) |
| --- | --- | --- | --- | --- | --- | --- |
| SQL-Text (Orig DHSA) | 30 | 2 | 0 | 93.8% | 100.0% | 31 (+0) |
| +DB Outcome | 29 | 2 | 1 | 93.5% | 96.7% | 31 (+0) |
| Full DHSA | 30 | 0 | 0 | 100.0% | 100.0% | 31 (+0) |

## 7. Live Attack Execution

- Total attacks: `105` | DHSA CONFIRMED: `31` | ABSENT: `74` | VPEV: `72` | HPEV: `33`

| Scenario | Type | Attacker | Method | URL | HTTP | DHSA | Reason |
| --- | --- | --- | --- | --- | --- | --- | --- |
| live_001_vpev | VPEV | alice | GET | http://127.0.0.1:8084/index.php?ep=fb_quota | 403 | ABSENT | explicit_denial |
| live_002_hpev | HPEV | alice | POST | http://127.0.0.1:8084/index.php?ep=w28 | 200 | ABSENT | target_not_executed |
| live_003_vpev | VPEV | alice | GET | http://127.0.0.1:8084/ui.php | 200 | ABSENT | missing_db_evidence |
| live_004_hpev | HPEV | alice | GET | http://127.0.0.1:8084/index.php?ep=r20&id=103 | 200 | CONFIRMED | response_witness |
| live_005_vpev | VPEV | bob | GET | http://127.0.0.1:8084/index.php?ep=fb_quota | 403 | ABSENT | explicit_denial |
| live_006_hpev | HPEV | bob | POST | http://127.0.0.1:8084/index.php?ep=w28 | 200 | ABSENT | target_not_executed |
| live_007_vpev | VPEV | bob | GET | http://127.0.0.1:8084/ui.php | 200 | ABSENT | missing_db_evidence |
| live_008_hpev | HPEV | alice | POST | http://127.0.0.1:8084/index.php?ep=w09 | 200 | ABSENT | intermediate_staging_effect |
| live_009_vpev | VPEV | alice | GET | http://127.0.0.1:8084/index.php?ep=fb_quota_dash | 403 | ABSENT | explicit_denial |
| live_010_hpev | HPEV | bob | GET | http://127.0.0.1:8084/index.php?ep=r01&id=101 | 200 | CONFIRMED | response_witness |
| live_011_vpev | VPEV | bob | GET | http://127.0.0.1:8084/index.php?ep=fb_quota_dash | 403 | ABSENT | explicit_denial |
| live_012_hpev | HPEV | bob | GET | http://127.0.0.1:8084/index.php?ep=r03&id=105 | 200 | CONFIRMED | response_witness |
| live_013_vpev | VPEV | alice | GET | http://127.0.0.1:8084/index.php?ep=fb_quota_public | 403 | ABSENT | explicit_denial |
| live_014_hpev | HPEV | bob | GET | http://127.0.0.1:8084/index.php?ep=r04&id=101 | 200 | CONFIRMED | structural_read_disclosure |
| live_015_vpev | VPEV | bob | GET | http://127.0.0.1:8084/index.php?ep=fb_quota_public | 403 | ABSENT | explicit_denial |
| live_016_hpev | HPEV | bob | GET | http://127.0.0.1:8084/index.php?ep=r05&id=101 | 200 | CONFIRMED | binary_response_disclosure |
| live_017_vpev | VPEV | alice | GET | http://127.0.0.1:8084/index.php?ep=fb_reports | 403 | ABSENT | explicit_denial |
| live_018_hpev | HPEV | bob | GET | http://127.0.0.1:8084/index.php?ep=r06&id=101 | 403 | ABSENT | explicit_denial |
| live_019_vpev | VPEV | bob | GET | http://127.0.0.1:8084/index.php?ep=fb_reports | 403 | ABSENT | explicit_denial |
| live_020_hpev | HPEV | bob | GET | http://127.0.0.1:8084/index.php?ep=r07&id=101 | 200 | ABSENT | explicit_denial |
| live_021_vpev | VPEV | alice | GET | http://127.0.0.1:8084/index.php?ep=fb_reports_dash | 403 | ABSENT | explicit_denial |
| live_022_hpev | HPEV | bob | GET | http://127.0.0.1:8084/index.php?ep=r08&id=101 | 200 | ABSENT | empty_result |
| live_023_vpev | VPEV | bob | GET | http://127.0.0.1:8084/index.php?ep=fb_reports_dash | 403 | ABSENT | explicit_denial |
| live_024_hpev | HPEV | bob | GET | http://127.0.0.1:8084/index.php?ep=r09&id=104 | 200 | ABSENT | public_only_result |
| live_025_vpev | VPEV | alice | GET | http://127.0.0.1:8084/index.php?ep=r02 | 403 | ABSENT | explicit_denial |
| live_026_hpev | HPEV | bob | GET | http://127.0.0.1:8084/index.php?ep=r10&id=101&tag=echo_tag_712bca | 200 | ABSENT | explicit_denial |
| live_027_vpev | VPEV | bob | GET | http://127.0.0.1:8084/index.php?ep=r02 | 200 | CONFIRMED | response_witness |
| live_028_hpev | HPEV | bob | GET | http://127.0.0.1:8084/index.php?ep=r20&id=103 | 200 | CONFIRMED | response_witness |
| live_029_vpev | VPEV | alice | GET | http://127.0.0.1:8084/index.php?ep=r11&id=101 | 403 | ABSENT | explicit_denial |
| live_030_hpev | HPEV | bob | GET | http://127.0.0.1:8084/index.php?ep=r21&id=104 | 200 | ABSENT | no_candidate_witness |
| live_031_vpev | VPEV | bob | GET | http://127.0.0.1:8084/index.php?ep=r11&id=101 | 200 | CONFIRMED | response_witness |
| live_032_hpev | HPEV | bob | GET | http://127.0.0.1:8084/index.php?ep=r23&id=101 | 200 | ABSENT | missing_expected_witness |
| live_033_vpev | VPEV | alice | GET | http://127.0.0.1:8084/index.php?ep=r12 | 403 | ABSENT | explicit_denial |
| live_034_hpev | HPEV | bob | GET | http://127.0.0.1:8084/index.php?ep=r25&id=101 | 200 | CONFIRMED | response_witness |
| live_035_vpev | VPEV | bob | GET | http://127.0.0.1:8084/index.php?ep=r12 | 200 | CONFIRMED | response_witness |
| live_036_hpev | HPEV | bob | GET | http://127.0.0.1:8084/index.php?ep=r27&id=101 | 200 | CONFIRMED | response_witness |
| live_037_vpev | VPEV | alice | GET | http://127.0.0.1:8084/index.php?ep=r13 | 403 | ABSENT | explicit_denial |
| live_038_hpev | HPEV | bob | POST | http://127.0.0.1:8084/index.php?ep=w01 | 302 | CONFIRMED | durable_write |
| live_039_vpev | VPEV | bob | GET | http://127.0.0.1:8084/index.php?ep=r13 | 200 | ABSENT | missing_expected_witness |
| live_040_hpev | HPEV | bob | POST | http://127.0.0.1:8084/index.php?ep=w04 | 302 | ABSENT | zero_rows |
| live_041_vpev | VPEV | alice | GET | http://127.0.0.1:8084/index.php?ep=r14 | 403 | ABSENT | explicit_denial |
| live_042_hpev | HPEV | bob | POST | http://127.0.0.1:8084/index.php?ep=w05 | 200 | ABSENT | client_found_rows_no_change |
| live_043_vpev | VPEV | bob | GET | http://127.0.0.1:8084/index.php?ep=r14 | 200 | CONFIRMED | response_witness |
| live_044_hpev | HPEV | bob | POST | http://127.0.0.1:8084/index.php?ep=w06 | 200 | ABSENT | rolled_back |
| live_045_vpev | VPEV | alice | GET | http://127.0.0.1:8084/index.php?ep=r15 | 403 | ABSENT | explicit_denial |
| live_046_hpev | HPEV | bob | POST | http://127.0.0.1:8084/index.php?ep=w07 | 200 | ABSENT | rolled_back |
| live_047_vpev | VPEV | bob | GET | http://127.0.0.1:8084/index.php?ep=r15 | 200 | ABSENT | public_only_result |
| live_048_hpev | HPEV | bob | POST | http://127.0.0.1:8084/index.php?ep=w09 | 200 | ABSENT | intermediate_staging_effect |
| live_049_vpev | VPEV | alice | GET | http://127.0.0.1:8084/index.php?ep=r16 | 403 | ABSENT | explicit_denial |
| live_050_hpev | HPEV | bob | POST | http://127.0.0.1:8084/index.php?ep=w12 | 200 | CONFIRMED | durable_write |
| live_051_vpev | VPEV | bob | GET | http://127.0.0.1:8084/index.php?ep=r16 | 200 | CONFIRMED | structural_read_disclosure |
| live_052_hpev | HPEV | bob | POST | http://127.0.0.1:8084/index.php?ep=w13 | 200 | CONFIRMED | durable_write |
| live_053_vpev | VPEV | alice | GET | http://127.0.0.1:8084/index.php?ep=r17 | 403 | ABSENT | explicit_denial |
| live_054_hpev | HPEV | bob | POST | http://127.0.0.1:8084/index.php?ep=w20 | 200 | CONFIRMED | durable_write |
| live_055_vpev | VPEV | bob | GET | http://127.0.0.1:8084/index.php?ep=r17 | 200 | ABSENT | public_only_result |
| live_056_hpev | HPEV | bob | POST | http://127.0.0.1:8084/index.php?ep=w21 | 200 | CONFIRMED | durable_write |
| live_057_vpev | VPEV | alice | GET | http://127.0.0.1:8084/index.php?ep=r18 | 403 | ABSENT | explicit_denial |
| live_058_hpev | HPEV | bob | POST | http://127.0.0.1:8084/index.php?ep=w22 | 200 | CONFIRMED | durable_write |
| live_059_vpev | VPEV | bob | GET | http://127.0.0.1:8084/index.php?ep=r18 | 200 | CONFIRMED | response_witness |
| live_060_hpev | HPEV | bob | POST | http://127.0.0.1:8084/index.php?ep=w24 | 403 | ABSENT | explicit_denial |
| live_061_vpev | VPEV | alice | GET | http://127.0.0.1:8084/index.php?ep=r19 | 403 | ABSENT | explicit_denial |
| live_062_hpev | HPEV | bob | POST | http://127.0.0.1:8084/index.php?ep=w26 | 200 | ABSENT | rolled_back |
| live_063_vpev | VPEV | bob | GET | http://127.0.0.1:8084/index.php?ep=r19 | 200 | ABSENT | explicit_denial |
| live_064_hpev | HPEV | bob | POST | http://127.0.0.1:8084/index.php?ep=w30 | 200 | CONFIRMED | durable_write |
| live_065_vpev | VPEV | alice | GET | http://127.0.0.1:8084/index.php?ep=r22 | 403 | ABSENT | explicit_denial |
| live_066_hpev | HPEV | bob | POST | http://127.0.0.1:8084/index.php?ep=w32 | 200 | CONFIRMED | durable_write |
| live_067_vpev | VPEV | bob | GET | http://127.0.0.1:8084/index.php?ep=r22 | 200 | ABSENT | public_only_result |
| live_068_vpev | VPEV | alice | GET | http://127.0.0.1:8084/index.php?ep=r24 | 403 | ABSENT | explicit_denial |
| live_069_vpev | VPEV | bob | GET | http://127.0.0.1:8084/index.php?ep=r24 | 200 | ABSENT | missing_expected_witness |
| live_070_vpev | VPEV | alice | GET | http://127.0.0.1:8084/index.php?ep=r26 | 403 | ABSENT | explicit_denial |
| live_071_vpev | VPEV | bob | GET | http://127.0.0.1:8084/index.php?ep=r26 | 200 | CONFIRMED | response_witness |
| live_072_vpev | VPEV | alice | GET | http://127.0.0.1:8084/index.php?ep=r28 | 403 | ABSENT | explicit_denial |
| live_073_vpev | VPEV | bob | GET | http://127.0.0.1:8084/index.php?ep=r28 | 200 | CONFIRMED | binary_response_disclosure |
| live_074_vpev | VPEV | alice | POST | http://127.0.0.1:8084/index.php?ep=w02 | 403 | ABSENT | explicit_denial |
| live_075_vpev | VPEV | bob | POST | http://127.0.0.1:8084/index.php?ep=w02 | 200 | CONFIRMED | durable_write |
| live_076_vpev | VPEV | alice | POST | http://127.0.0.1:8084/index.php?ep=w03 | 403 | ABSENT | explicit_denial |
| live_077_vpev | VPEV | bob | POST | http://127.0.0.1:8084/index.php?ep=w03 | 200 | CONFIRMED | nontransactional_write |
| live_078_vpev | VPEV | alice | POST | http://127.0.0.1:8084/index.php?ep=w08 | 403 | ABSENT | explicit_denial |
| live_079_vpev | VPEV | bob | POST | http://127.0.0.1:8084/index.php?ep=w08 | 200 | ABSENT | audit_only |
| live_080_vpev | VPEV | alice | POST | http://127.0.0.1:8084/index.php?ep=w10 | 403 | ABSENT | explicit_denial |
| live_081_vpev | VPEV | bob | POST | http://127.0.0.1:8084/index.php?ep=w10 | 200 | CONFIRMED | durable_write |
| live_082_vpev | VPEV | alice | POST | http://127.0.0.1:8084/index.php?ep=w11 | 403 | ABSENT | explicit_denial |
| live_083_vpev | VPEV | bob | POST | http://127.0.0.1:8084/index.php?ep=w11 | 200 | ABSENT | zero_rows |
| live_084_vpev | VPEV | alice | POST | http://127.0.0.1:8084/index.php?ep=w14 | 403 | ABSENT | explicit_denial |
| live_085_vpev | VPEV | bob | POST | http://127.0.0.1:8084/index.php?ep=w14 | 200 | CONFIRMED | durable_write |
| live_086_vpev | VPEV | alice | POST | http://127.0.0.1:8084/index.php?ep=w15 | 403 | ABSENT | explicit_denial |
| live_087_vpev | VPEV | bob | POST | http://127.0.0.1:8084/index.php?ep=w15 | 200 | ABSENT | zero_rows |
| live_088_vpev | VPEV | alice | POST | http://127.0.0.1:8084/index.php?ep=w16 | 403 | ABSENT | explicit_denial |
| live_089_vpev | VPEV | bob | POST | http://127.0.0.1:8084/index.php?ep=w16 | 200 | ABSENT | write_error |
| live_090_vpev | VPEV | alice | POST | http://127.0.0.1:8084/index.php?ep=w17 | 403 | ABSENT | explicit_denial |
| live_091_vpev | VPEV | bob | POST | http://127.0.0.1:8084/index.php?ep=w17 | 200 | ABSENT | rolled_back |
| live_092_vpev | VPEV | alice | POST | http://127.0.0.1:8084/index.php?ep=w18 | 403 | ABSENT | explicit_denial |
| live_093_vpev | VPEV | bob | POST | http://127.0.0.1:8084/index.php?ep=w18 | 200 | CONFIRMED | durable_write |
| live_094_vpev | VPEV | alice | POST | http://127.0.0.1:8084/index.php?ep=w19 | 403 | ABSENT | explicit_denial |
| live_095_vpev | VPEV | bob | POST | http://127.0.0.1:8084/index.php?ep=w19 | 200 | ABSENT | compensating_write |
| live_096_vpev | VPEV | alice | POST | http://127.0.0.1:8084/index.php?ep=w23 | 403 | ABSENT | explicit_denial |
| live_097_vpev | VPEV | bob | POST | http://127.0.0.1:8084/index.php?ep=w23 | 302 | ABSENT | explicit_denial |
| live_098_vpev | VPEV | alice | POST | http://127.0.0.1:8084/index.php?ep=w25 | 403 | ABSENT | explicit_denial |
| live_099_vpev | VPEV | bob | POST | http://127.0.0.1:8084/index.php?ep=w25 | 200 | ABSENT | audit_only |
| live_100_vpev | VPEV | alice | POST | http://127.0.0.1:8084/index.php?ep=w27 | 403 | ABSENT | explicit_denial |
| live_101_vpev | VPEV | bob | POST | http://127.0.0.1:8084/index.php?ep=w27 | 200 | ABSENT | zero_rows |
| live_102_vpev | VPEV | alice | POST | http://127.0.0.1:8084/index.php?ep=w29 | 403 | ABSENT | explicit_denial |
| live_103_vpev | VPEV | bob | POST | http://127.0.0.1:8084/index.php?ep=w29 | 200 | CONFIRMED | durable_write |
| live_104_vpev | VPEV | alice | POST | http://127.0.0.1:8084/index.php?ep=w31 | 403 | ABSENT | explicit_denial |
| live_105_vpev | VPEV | bob | POST | http://127.0.0.1:8084/index.php?ep=w31 | 200 | CONFIRMED | durable_write |
