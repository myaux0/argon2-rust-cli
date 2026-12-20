use rand::Rng;
use std::collections::HashMap;
use std::io::Write;
use std::process::Command;

const REF_BINARY: &str = "argon2";
// We assume the binary is at the standard release location relative to the test runner.
const RUST_BINARY: &str = "./target/release/argon2-rust-cli";

fn generate_random_string(len: usize) -> String {
    let mut rng = rand::rng();
    const CHARSET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    (0..len)
        .map(|_| {
            let idx = rng.random_range(0..CHARSET.len());
            CHARSET[idx] as char
        })
        .collect()
}

fn run_argon2(binary: &str, salt: &str, password: &str, args: &[String]) -> Result<String, String> {
    let mut cmd = Command::new(binary);
    cmd.arg(salt);
    for arg in args {
        cmd.arg(arg);
    }

    // Setup stdin
    cmd.stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Failed to spawn {}: {}", binary, e))?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(password.as_bytes())
            .map_err(|e| format!("Failed to write to stdin: {}", e))?;
    }

    let output = child
        .wait_with_output()
        .map_err(|e| format!("Failed to wait: {}", e))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("Command failed: {}", stderr));
    }

    Ok(String::from_utf8_lossy(&output.stdout).to_string())
}

fn parse_output(output: &str) -> HashMap<String, String> {
    let mut data = HashMap::new();
    for line in output.lines() {
        if let Some((key, val)) = line.split_once(':') {
            data.insert(key.trim().to_string(), val.trim().to_string());
        }
    }
    data
}

fn build_release_binary() {
    let status = Command::new("cargo")
        .args(["build", "--release", "--bin", "argon2-rust-cli"])
        .status()
        .expect("Failed to build binary");
    assert!(status.success(), "Construction of binary failed");
}

fn verify(i: u32, memory_exp: u32, parallelism: u32, variant: &str) -> bool {
    let salt = generate_random_string(8);
    let password = generate_random_string(12);

    let mut args = Vec::new();
    if !variant.is_empty() {
        args.push(format!("-{}", variant));
    }
    args.push("-t".to_string());
    args.push(i.to_string());
    args.push("-m".to_string());
    args.push(memory_exp.to_string());
    args.push("-p".to_string());
    args.push(parallelism.to_string());

    let ref_out = match run_argon2(REF_BINARY, &salt, &password, &args) {
        Ok(out) => out,
        Err(e) => {
            eprintln!("Reference binary error: {}", e);
            return false;
        }
    };

    let rust_out = match run_argon2(RUST_BINARY, &salt, &password, &args) {
        Ok(out) => out,
        Err(e) => {
            eprintln!("Rust binary error: {}", e);
            return false;
        }
    };

    let ref_data = parse_output(&ref_out);
    let rust_data = parse_output(&rust_out);

    let keys_to_check = ["Iterations", "Memory", "Parallelism", "Hash", "Encoded"];

    let mut success = true;
    for key in keys_to_check {
        let ref_val = ref_data.get(key);
        let rust_val = rust_data.get(key);

        if ref_val.is_none() {
            continue;
        } // e/-r flags not processed here yet

        if rust_val.is_none() {
            eprintln!("Mismatch: key '{}' missing in Rust output", key);
            success = false;
            continue;
        }

        if ref_val != rust_val {
            eprintln!(
                "Mismatch for '{}':\n  Ref:  {:?}\n  Rust: {:?}",
                key, ref_val, rust_val
            );
            success = false;
        }
    }

    if success {
        println!("OK");
    }
    success
}

#[test]
fn test_argon2_compatibility() {
    build_release_binary();

    // Basic Test
    assert!(verify(3, 12, 1, "i"), "Basic test failed");

    let mut rng = rand::rng();
    let variants = ["i", "d", "id"];

    for _ in 0..20 {
        let iterations = rng.random_range(1..=5);
        let parallelism = rng.random_range(1..=4);
        // Ensure valid memory: 2^m >= 8 * p. Up to 16 MiB keeps the random
        // suite reasonably fast while still covering more than the old 4 MiB
        // ceiling.
        let memory_exp = rng.random_range(6..=14);
        let var_idx = rng.random_range(0..variants.len());
        let variant = variants[var_idx];

        if !verify(iterations, memory_exp, parallelism, variant) {
            panic!(
                "Random test failed with: t={}, m={}, p={}, var={}",
                iterations, memory_exp, parallelism, variant
            );
        }
    }
}

#[test]
#[ignore = "allocates 256 MiB; run explicitly with --ignored"]
fn test_high_memory_compatibility() {
    build_release_binary();
    assert!(
        verify(3, 18, 4, "id"),
        "256 MiB Argon2id compatibility test failed"
    );
}

// Debug binary is always built by `cargo test` for integration tests
const RUST_DEBUG_BINARY: &str = "./target/debug/argon2-rust-cli";

#[test]
fn test_encoded_output_matches_reference() {
    let salt = generate_random_string(8);
    let password = generate_random_string(12);
    let args = vec!["-e".to_string()];

    let ref_out = run_argon2(REF_BINARY, &salt, &password, &args).expect("reference failed");
    let rust_out = run_argon2(RUST_DEBUG_BINARY, &salt, &password, &args).expect("rust failed");

    assert_eq!(ref_out, rust_out, "-e output differs from reference");
}

#[test]
fn test_raw_output_matches_reference() {
    let salt = generate_random_string(8);
    let password = generate_random_string(12);
    let args = vec!["-r".to_string()];

    let ref_out = run_argon2(REF_BINARY, &salt, &password, &args).expect("reference failed");
    let rust_out = run_argon2(RUST_DEBUG_BINARY, &salt, &password, &args).expect("rust failed");

    assert_eq!(ref_out, rust_out, "-r output differs from reference");
}

#[test]
fn test_stdin_read_verbatim() {
    let salt = generate_random_string(8);
    let args = vec!["-e".to_string()];

    // Trailing newlines and inner newlines are part of the password, as in the reference
    for password in ["password\n", "pass\nword", "  password  "] {
        let ref_out = run_argon2(REF_BINARY, &salt, password, &args).expect("reference failed");
        let rust_out = run_argon2(RUST_DEBUG_BINARY, &salt, password, &args).expect("rust failed");

        assert_eq!(
            ref_out, rust_out,
            "stdin handling differs from reference for {:?}",
            password
        );
    }
}

#[cfg(unix)]
#[test]
fn test_binary_salt_from_argv() {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;

    // Include bytes that are not valid UTF-8.
    let salt = OsString::from_vec(vec![0x80, 0xff, 0xfe, b'a', b'b', b'c', b'd', b'e']);
    let password = b"password";

    let run = |binary: &str, args: &[&str]| {
        let mut cmd = Command::new(binary);
        cmd.arg(&salt);
        for arg in args {
            cmd.arg(arg);
        }
        cmd.stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        let mut child = cmd.spawn().expect("Failed to spawn binary");
        child
            .stdin
            .take()
            .unwrap()
            .write_all(password)
            .expect("Failed to write password");
        let output = child.wait_with_output().expect("Failed to wait");
        assert!(
            output.status.success(),
            "Binary failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        output.stdout
    };

    let args = ["-e"];
    let ref_out = run(REF_BINARY, &args);
    let rust_out = run(RUST_DEBUG_BINARY, &args);
    assert_eq!(ref_out, rust_out, "raw salt output differs from reference");
}

#[test]
fn test_short_salt_fails_before_hashing() {
    let output = Command::new(RUST_DEBUG_BINARY)
        .arg("1234567")
        .output()
        .expect("Failed to run debug binary");

    assert!(!output.status.success(), "Short salt should fail");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("Invalid salt: minimum length is 8 characters"),
        "unexpected stderr: {stderr}"
    );
    assert!(
        !stderr.contains("Hashing failed"),
        "salt validation should happen before hashing: {stderr}"
    );
}
