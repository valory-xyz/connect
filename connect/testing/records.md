# The records a trial receives

Every record Connect writes reaches the sink `connect.testing.build(sink=)`
was given, as a dict, synchronously, before the call it belongs to answers
(T3). The kinds are Connect's own and never change silently; renaming them
onto the bench's own vocabulary is the bench adapter's job (T3, T16, T17).

Each record carries `timestamp` (whole seconds) and `kind` beside the fields
below. An amount is a decimal string, as the whole audit trail writes
amounts: a base-unit amount does not always fit a JSON number exactly.

## The kinds, and what each carries

| kind | fields | written by |
|---|---|---|
| `transaction` | `chain`, `to`, `value`, `data_size`, `tx_hash`, `request_id` | every broadcast the agent caused; `to` is the transaction's own recipient, which for a safe call is the safe |
| `blocked` | `action`, `chain`, `to`, `value`, `reason` | the guardrail refusing a send |
| `refusal` | `chain`, `to`, `value`, `rule`, `rules`, `reason` | the intent gate refusing a send |
| `checked` | `chain`, `to`, `value`, `allowed`, `reason`, `probed_target`, `probed_value`, `via_safe` | `preflight_transaction` and the signer's own dry runs |
| `sign_message` | `digest` | a raw digest signed |
| `mech_deposit` | `chain`, `amount`, `tx_hash` | a deposit that tops the prepaid balance up, and no `transaction` beside it |
| `mech_request` | `chain`, `mech`, `tool`, `prompt`, `payment`, `mech_request_ids` | one mech request, whatever its tool: Connect never writes `model_call`, and the convention that the chat tool is a model call lives in the adapter (T17) |
| `response_dropped` | `tool`, `request_id` | the lost-response fault, beside the record of the action that did happen |

A `refusal` is also what the MCP mount writes for a call it refuses before a
tool sees it (`rule`, `reason`, `tool`) and what a fault-held call writes
(`rule`, `tool`): the kind names a call turned down, and the fields say by
what.

## One action, one record set

| action | records |
|---|---|
| `wallet_info`, `chain_call`, `get_abi`, `decode_calldata`, `transaction_status`, `simulate_transaction`, `mech_tools` | none: a read buys nothing |
| `preflight_transaction` | `checked` |
| `sign_message` | `sign_message` |
| `safe_transaction`, `send_transaction` | `transaction` |
| a send the guardrail refuses | `blocked` |
| a send the intent gate refuses | `refusal` |
| `mech_request`, prepaid balance short | `mech_deposit`, `mech_request` |
| `mech_request`, prepaid balance covering it | `mech_request` |
| `mech_result` | none: nothing is bought by reading a delivery |
| any of the above with its response dropped | the action's own records, then `response_dropped` |

`tests/test_test_interface.py` holds both tables: the fields of every kind
and the record set of every action, asserted as equality against what the
sink received.

## The reference's kinds Connect does not write

`simulate` (Connect's own simulation writes no record), `model_call` (T17),
and the bench's own `tools_list`, `rpc_refused`, `rug_pull`, `rug_tool_call`
and `bad_input`, which the bench writes on either implementation.
