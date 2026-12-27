use orditela_evolution::{WasmBudget, WasmPolicy, WasmPolicyError, hash_condition};

/// Build a valid Wasm binary module exporting `select(i64, i32) -> i32` with
/// the given function body instructions (excluding trailing `0x0b` end opcode).
fn build_select_wasm(body_opcodes: &[u8]) -> Vec<u8> {
    let mut out = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];

    // Type section (id=1): 1 func type (i64, i32) -> (i32)
    // 0x60 (func), 2 params [0x7e=i64, 0x7f=i32], 1 result [0x7f=i32]
    out.extend_from_slice(&[0x01, 0x07, 0x01, 0x60, 0x02, 0x7e, 0x7f, 0x01, 0x7f]);

    // Function section (id=3): 1 function using type 0
    out.extend_from_slice(&[0x03, 0x02, 0x01, 0x00]);

    // Export section (id=7): export "select" -> func 0
    let name = b"select";
    let export_sec_len = 1 + 1 + name.len() + 1 + 1;
    out.push(0x07);
    out.push(export_sec_len as u8);
    out.push(0x01); // 1 export
    out.push(name.len() as u8);
    out.extend_from_slice(name);
    out.push(0x00); // func kind
    out.push(0x00); // func index 0

    // Code section (id=10): 1 body
    let body_len = 1 + body_opcodes.len() + 1; // 0 locals + opcodes + end(0x0b)
    let code_sec_len = 1 + 1 + body_len;
    out.push(0x0a);
    out.push(code_sec_len as u8);
    out.push(0x01); // 1 function body
    out.push(body_len as u8);
    out.push(0x00); // 0 local decls
    out.extend_from_slice(body_opcodes);
    out.push(0x0b); // end

    out
}

/// Build a valid Wasm module that imports `env::now() -> i32` (must be rejected).
fn build_importing_wasm() -> Vec<u8> {
    let mut out = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];

    // Type section: type 0 = () -> i32, type 1 = (i64, i32) -> i32 (11 bytes = 0x0b)
    out.extend_from_slice(&[
        0x01, 0x0b, 0x02, 0x60, 0x00, 0x01, 0x7f, 0x60, 0x02, 0x7e, 0x7f, 0x01, 0x7f,
    ]);

    // Import section (id=2): 1 import "env"."now" func type 0
    out.extend_from_slice(&[
        0x02, 0x0b, 0x01, 0x03, b'e', b'n', b'v', 0x03, b'n', b'o', b'w', 0x00, 0x00,
    ]);

    // Function section: 1 defined func using type 1
    out.extend_from_slice(&[0x03, 0x02, 0x01, 0x01]);

    // Export section: "select" -> func 1
    out.extend_from_slice(&[
        0x07, 0x0a, 0x01, 0x06, b's', b'e', b'l', b'e', b'c', b't', 0x00, 0x01,
    ]);

    // Code section: return 0
    out.extend_from_slice(&[0x0a, 0x06, 0x01, 0x04, 0x00, 0x41, 0x00, 0x0b]);

    out
}

#[test]
fn deterministic_wasm_policy_selects_eligible_channel() {
    // select(condition_hash: i64, eligible_len: i32) -> i32:
    //   return (i32.wrap_i64(local.get 0) & 0x7fff_ffff) % local.get 1
    // Simpler deterministic selector: if (i32.wrap_i64(local 0) & 1) == 0 -> 0 else 1
    let body = [
        0x20, 0x00, // local.get 0 (i64)
        0xa7, // i32.wrap_i64
        0x41, 0x01, // i32.const 1
        0x71, // i32.and
        0x20, 0x01, // local.get 1 (eligible_len)
        0x70, // i32.rem_u
    ];
    let wasm = build_select_wasm(&body);
    let policy = WasmPolicy::load_bytes(&wasm, WasmBudget::build_class()).unwrap();
    let eligible = vec!["alpha".to_owned(), "beta".to_owned()];

    let hash = hash_condition("routine-task");
    let (ch1, d1) = policy.select_channel(hash, &eligible).unwrap();
    let (ch2, d2) = policy.select_channel(hash, &eligible).unwrap();
    assert_eq!(ch1, ch2);
    assert_eq!(d1.digest, d2.digest);
    assert!(d1.fuel_consumed > 0);
    assert!(eligible.contains(&ch1));
}

#[test]
fn wasm_policy_rejects_ambient_imports() {
    let wasm = build_importing_wasm();
    let err = WasmPolicy::load_bytes(&wasm, WasmBudget::build_class()).unwrap_err();
    assert_eq!(
        err,
        WasmPolicyError::AmbientImportsForbidden("env::now".to_owned())
    );
}

#[test]
fn wasm_policy_enforces_fuel_budget_on_infinite_loop() {
    // loop { br 0 } unreachable
    let body = [
        0x03, 0x40, // loop (empty block type)
        0x0c, 0x00, // br 0
        0x0b, // end loop
        0x41, 0x00, // i32.const 0
    ];
    let wasm = build_select_wasm(&body);
    let budget = WasmBudget {
        fuel_limit: 500,
        max_memory_bytes: 64 * 1024,
    };
    let policy = WasmPolicy::load_bytes(&wasm, budget).unwrap();
    let err = policy.select_channel(1, &["alpha".to_owned()]).unwrap_err();
    assert_eq!(err, WasmPolicyError::FuelExhausted);
}

#[test]
fn wasm_policy_refuses_out_of_bounds_channel_index() {
    // Always returns 99
    let body = [0x41, 0xe3, 0x00]; // i32.const 99 (LEB128: 99 = 0x63 -> signed LEB128 0xe3 0x00)
    let wasm = build_select_wasm(&body);
    let policy = WasmPolicy::load_bytes(&wasm, WasmBudget::build_class()).unwrap();
    let err = policy.select_channel(0, &["only".to_owned()]).unwrap_err();
    assert_eq!(
        err,
        WasmPolicyError::OutOfBoundsSelection {
            index: 99,
            eligible_len: 1,
        }
    );
}
