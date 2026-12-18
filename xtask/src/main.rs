use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use fatfs::{FatType, FormatVolumeOptions, FsOptions};
use rand::RngCore;
use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair, SanType};
use server_core::fs::{AtomicStore, MemBlockDevice, NetworkBootConfig, TlsMaterial};
use server_core::hal::SECTOR_SIZE;
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{Cursor, Write};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::Command;

const MBR_PART_TYPE_FAT32_LBA: u8 = 0x0C;
const MBR_PART_TYPE_AB_KVS: u8 = 0xDA;

#[derive(Parser)]
#[command(name = "xtask", about = "Build, test, and package the Bare-Metal HTTPS/MCP Unikernel")]
struct Cli {
    #[command(subcommand)]
    command: Cmd,
}

#[derive(clap::Args)]
struct TokenArgs {
    /// 32バイト以上の MCP Bearer トークン（省略時は自動生成）
    #[arg(long, conflicts_with = "token_file")]
    token: Option<String>,
    /// コマンドラインに秘密を残さず、1行のファイルからトークンを読む
    #[arg(long)]
    token_file: Option<PathBuf>,
}

impl TokenArgs {
    fn resolve(self) -> Result<Option<String>> {
        let token = match self.token_file {
            Some(path) => {
                let s = fs::read_to_string(path).context("Cannot read token file")?;
                Some(s.trim_end_matches(['\r', '\n']).to_owned())
            }
            None => self.token,
        };
        if let Some(t) = &token
            && (t.len() < 32
                || !t.bytes().all(|b| b.is_ascii_graphic())
                || t.bytes().all(|b| b == t.as_bytes()[0]))
        {
            bail!(
                "Use at least 32 visible ASCII characters without spaces or a single repeated character"
            );
        }
        Ok(token)
    }
}

#[derive(Subcommand)]
enum Cmd {
    /// QEMU AArch64 用のカーネルと初期 A/B KVS ディスクイメージをビルドする
    BuildQemu {
        /// 既存の `dist/qemu-storage.img` を強制的に再フォーマットする
        #[arg(long)]
        reformat: bool,
        #[command(flatten)]
        token: TokenArgs,
    },
    /// QEMU AArch64 上でサーバーを起動し、ホスト 127.0.0.1:8080 (->80) / 8443 (->443) へ転送する
    RunQemu {
        #[arg(long, default_value_t = 8080)]
        http_port: u16,
        #[arg(long, default_value_t = 8443)]
        https_port: u16,
        #[arg(long)]
        reformat: bool,
        /// 仮想 PCIe NVMe SSD (`dist/qemu-nvme.img`, 64 MiB) を接続して NVMe 併用モードで起動する
        #[arg(long)]
        with_nvme: bool,
        #[command(flatten)]
        token: TokenArgs,
    },
    /// Raspberry Pi 5 用の起動可能な単一 microSD イメージ (`dist/rpi5-unikernel-httpd.img`) を生成する
    BuildRpi5Img {
        /// Raspberry Pi 5 に設定する固定 IPv4 アドレス
        #[arg(long, default_value = "192.168.1.50")]
        ip: Ipv4Addr,
        /// サブネットプレフィックス長 (例: 24)
        #[arg(long, default_value_t = 24)]
        prefix: u8,
        /// デフォルトゲートウェイ IPv4 アドレス
        #[arg(long, default_value = "192.168.1.1")]
        gateway: Ipv4Addr,
        /// 時刻同期用 NTP サーバー IPv4 アドレス (既定: time.cloudflare.com = 162.159.200.1)
        #[arg(long, default_value = "162.159.200.1")]
        ntp: Ipv4Addr,
        #[command(flatten)]
        token: TokenArgs,
        /// オフラインビルド（検証に合格した DTB・DTBO キャッシュのみ使用）
        #[arg(long)]
        offline: bool,
        /// 出力 `.img` ファイルパス
        #[arg(long, default_value = "dist/rpi5-unikernel-httpd.img")]
        output: PathBuf,
    },
    /// QEMU AArch64 を実際に起動し、HTTPリダイレクト・TLS 1.3・MCP配置・証明書無停止更新・電源断再起動永続化のE2E検証を自動実行する
    VerifyQemuE2e,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let root = workspace_root()?;

    match cli.command {
        Cmd::BuildQemu { reformat, token } => {
            build_qemu_artifacts(&root, reformat, token.resolve()?.as_deref(), 8443)?;
        }
        Cmd::RunQemu {
            http_port,
            https_port,
            reformat,
            with_nvme,
            token,
        } => {
            let kernel_elf = build_qemu_artifacts(&root, reformat, token.resolve()?.as_deref(), https_port)?;
            let disk_path = root.join("dist").join("qemu-storage.img");
            let nvme_path = root.join("dist").join("qemu-nvme.img");
            if with_nvme && (reformat || !nvme_path.exists()) {
                println!("Creating blank 64 MiB PCIe NVMe SSD image: {}", nvme_path.display());
                fs::write(&nvme_path, vec![0u8; 64 * 1024 * 1024])?;
            }
            let qemu_bin = find_qemu_aarch64()?;

            println!(
                "Starting QEMU AArch64 (with_nvme={}): HTTP -> http://127.0.0.1:{}/ , HTTPS/MCP -> https://127.0.0.1:{}/_mcp",
                with_nvme, http_port, https_port
            );

            let mut args: Vec<String> = vec![
                "-M".into(),
                "virt".into(),
                "-cpu".into(),
                "cortex-a76".into(),
                "-m".into(),
                "512M".into(),
                "-nographic".into(),
                "-global".into(),
                "virtio-mmio.force-legacy=false".into(),
                "-object".into(),
                "rng-builtin,id=rng0".into(),
                "-device".into(),
                "virtio-rng-device,rng=rng0".into(),
                "-drive".into(),
                format!("file={},if=none,format=raw,id=hd0", disk_path.display()),
                "-device".into(),
                "virtio-blk-device,drive=hd0".into(),
                "-netdev".into(),
                format!(
                    "user,id=net0,hostfwd=tcp:127.0.0.1:{}-:80,hostfwd=tcp:127.0.0.1:{}-:443",
                    http_port, https_port
                ),
                "-device".into(),
                "virtio-net-device,netdev=net0".into(),
                "-kernel".into(),
                kernel_elf.to_string_lossy().into_owned(),
            ];
            if with_nvme {
                args.push("-drive".into());
                args.push(format!("file={},if=none,format=raw,id=nvme0", nvme_path.display()));
                args.push("-device".into());
                args.push("nvme,serial=deadbeef,drive=nvme0".into());
            }

            let status = Command::new(qemu_bin)
                .current_dir(&root)
                .args(&args)
                .status()
                .context("Failed to launch qemu-system-aarch64")?;

            if !status.success() {
                bail!("QEMU exited with status: {}", status);
            }
        }
        Cmd::BuildRpi5Img {
            ip,
            prefix,
            gateway,
            ntp,
            token,
            offline,
            output,
        } => {
            build_rpi5_sdcard_image(&root, ip, prefix, gateway, ntp, token.resolve()?.as_deref(), offline, &output)?;
        }
        Cmd::VerifyQemuE2e => {
            run_automated_qemu_e2e(&root)?;
        }
    }

    Ok(())
}

fn workspace_root() -> Result<PathBuf> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    Ok(manifest_dir
        .parent()
        .context("Cannot find workspace root")?
        .to_path_buf())
}

fn build_qemu_artifacts(
    root: &Path,
    reformat: bool,
    explicit_token: Option<&str>,
    https_port: u16,
) -> Result<PathBuf> {
    println!("[1/2] Building `platform-qemu` (aarch64-unknown-none --release)...");
    let status = Command::new("cargo")
        .current_dir(root)
        .env("QEMU_HTTPS_PORT", https_port.to_string())
        .args([
            "build",
            "--target",
            "aarch64-unknown-none",
            "--release",
            "-p",
            "platform-qemu",
        ])
        .status()
        .context("cargo build failed")?;
    if !status.success() {
        bail!("Failed to compile platform-qemu");
    }

    let dist_dir = root.join("dist");
    fs::create_dir_all(&dist_dir)?;
    let disk_path = dist_dir.join("qemu-storage.img");
    let creds_path = dist_dir.join("qemu-mcp-credentials.json");

    if reformat || !disk_path.exists() {
        println!("[2/2] Formatting 32 MiB A/B crash-safe storage image for QEMU...");
        let token = explicit_token
            .map(str::to_string)
            .unwrap_or_else(generate_random_hex_token);
        let token_sha256: [u8; 32] = Sha256::digest(token.as_bytes()).into();

        let (cert_pem, key_pem) = generate_bootstrap_self_signed_cert(&[
            Ipv4Addr::new(127, 0, 0, 1),
            Ipv4Addr::new(10, 0, 2, 15),
        ])?;

        // 32 MiB = 65,536 sectors
        let mem_dev = MemBlockDevice::new_zeroed(65_536);
        let net_cfg = NetworkBootConfig {
            ipv4_addr: [10, 0, 2, 15],
            prefix_len: 24,
            gateway_ipv4: [10, 0, 2, 2],
            ntp_server_ipv4: [162, 159, 200, 1],
            mcp_token_sha256: token_sha256,
        };
        let store = AtomicStore::format(
            mem_dev,
            net_cfg,
            TlsMaterial {
                cert_pem: cert_pem.clone().into_bytes(),
                key_pem: key_pem.into_bytes(),
            },
            vec![(
                "/index.html".to_string(),
                Some("text/html; charset=utf-8".to_string()),
                default_welcome_html("QEMU AArch64").into_bytes(),
            )],
        )
        .map_err(|e| anyhow::anyhow!("AtomicStore::format failed: {:?}", e))?;

        fs::write(&disk_path, store.into_inner_device().into_bytes())?;
        let endpoint = format!("https://127.0.0.1:{https_port}/_mcp");
        write_credentials_file(&creds_path, &endpoint, &token, &cert_pem)?;
        println!("  -> Storage image: {}", disk_path.display());
        println!("  -> MCP credentials: {}", creds_path.display());
    } else {
        println!(
            "[2/2] Reusing existing QEMU storage image: {}",
            disk_path.display()
        );
    }

    Ok(root
        .join("target")
        .join("aarch64-unknown-none")
        .join("release")
        .join("platform-qemu"))
}

#[allow(clippy::too_many_arguments)]
fn build_rpi5_sdcard_image(
    root: &Path,
    ip: Ipv4Addr,
    prefix: u8,
    gateway: Ipv4Addr,
    ntp: Ipv4Addr,
    explicit_token: Option<&str>,
    offline: bool,
    output: &Path,
) -> Result<()> {
    println!("[1/5] Building `platform-rpi5` (aarch64-unknown-none --release)...");
    let status = Command::new("cargo")
        .current_dir(root)
        .args([
            "build",
            "--target",
            "aarch64-unknown-none",
            "--release",
            "-p",
            "platform-rpi5",
        ])
        .status()
        .context("cargo build platform-rpi5 failed")?;
    if !status.success() {
        bail!("Failed to compile platform-rpi5");
    }

    let elf_path = root
        .join("target")
        .join("aarch64-unknown-none")
        .join("release")
        .join("platform-rpi5");
    let dist_dir = root.join("dist");
    fs::create_dir_all(&dist_dir)?;
    let kernel_img_path = dist_dir.join("kernel_2712.img");

    println!("[2/5] Extracting raw AArch64 kernel image (`kernel_2712.img`) via llvm-objcopy...");
    let objcopy = find_llvm_objcopy()?;
    let st = Command::new(&objcopy)
        .args([
            "-O",
            "binary",
            &elf_path.to_string_lossy(),
            &kernel_img_path.to_string_lossy(),
        ])
        .status()
        .context("Failed to execute llvm-objcopy")?;
    if !st.success() {
        bail!("llvm-objcopy failed");
    }
    let kernel_bytes = fs::read(&kernel_img_path)?;
    println!("  -> kernel_2712.img size: {} bytes", kernel_bytes.len());

    println!("[3/5] Preparing Raspberry Pi 5 Device Tree files...");
    let fw_cache = root.join("firmware-cache");
    fs::create_dir_all(fw_cache.join("overlays"))?;
    let dtb_bytes = fetch_or_cached_pi5_fw(
        &fw_cache,
        "bcm2712-rpi-5-b.dtb",
        "5dc2627ac581eb9f82366bc28011e1e70a7da41a63a10ecca908ab2719766945",
        offline,
    )?;
    let dtbo_d0_bytes = fetch_or_cached_pi5_fw(
        &fw_cache,
        "overlays/bcm2712d0.dtbo",
        "b73210c9256ff4b4963365f9acc49c0f7449f17eeddf21355e23dd011da899ec",
        offline,
    )?;

    println!("[4/5] Building Partition 1 (64 MiB FAT32 boot) & Partition 2 (64 MiB A/B KVS)...");
    let fat_part_bytes = build_fat32_boot_partition(&kernel_bytes, &dtb_bytes, &dtbo_d0_bytes)?;

    let token = explicit_token
        .map(str::to_string)
        .unwrap_or_else(generate_random_hex_token);
    let token_sha256: [u8; 32] = Sha256::digest(token.as_bytes()).into();
    let (cert_pem, key_pem) = generate_bootstrap_self_signed_cert(&[ip, Ipv4Addr::new(127, 0, 0, 1)])?;

    // 64 MiB = 131,072 sectors
    let part2_sectors: u64 = 131_072;
    let mem_dev = MemBlockDevice::new_zeroed(part2_sectors);
    let net_cfg = NetworkBootConfig {
        ipv4_addr: ip.octets(),
        prefix_len: prefix,
        gateway_ipv4: gateway.octets(),
        ntp_server_ipv4: ntp.octets(),
        mcp_token_sha256: token_sha256,
    };
    let store = AtomicStore::format(
        mem_dev,
        net_cfg,
        TlsMaterial {
            cert_pem: cert_pem.clone().into_bytes(),
            key_pem: key_pem.into_bytes(),
        },
        vec![(
            "/index.html".to_string(),
            Some("text/html; charset=utf-8".to_string()),
            default_welcome_html("Raspberry Pi 5 Bare-Metal").into_bytes(),
        )],
    )
    .map_err(|e| anyhow::anyhow!("Failed to format RPi5 A/B KVS partition: {:?}", e))?;
    let kvs_part_bytes = store.into_inner_device().into_bytes();

    println!("[5/5] Assembling MBR Partition Table and writing single SD image...");
    // レイアウト:
    // - LBA 0..2048 (1 MiB): MBR & アラインメントパディング
    // - LBA 2048..133120 (64 MiB): Partition 1 (FAT32 LBA 0x0C, Bootable)
    // - LBA 133120..264192 (64 MiB): Partition 2 (A/B KVS 0xDA)
    let p1_start_lba: u32 = 2048;
    let p1_sectors: u32 = (fat_part_bytes.len() / SECTOR_SIZE) as u32;
    let p2_start_lba: u32 = p1_start_lba + p1_sectors;
    let p2_sectors: u32 = (kvs_part_bytes.len() / SECTOR_SIZE) as u32;
    let total_sectors = (p2_start_lba + p2_sectors) as usize;

    let mut full_img = vec![0u8; total_sectors * SECTOR_SIZE];
    write_mbr_entry(&mut full_img[446..462], 0x80, MBR_PART_TYPE_FAT32_LBA, p1_start_lba, p1_sectors);
    write_mbr_entry(&mut full_img[462..478], 0x00, MBR_PART_TYPE_AB_KVS, p2_start_lba, p2_sectors);
    full_img[510] = 0x55;
    full_img[511] = 0xAA;

    let p1_byte_off = (p1_start_lba as usize) * SECTOR_SIZE;
    full_img[p1_byte_off..p1_byte_off + fat_part_bytes.len()].copy_from_slice(&fat_part_bytes);

    let p2_byte_off = (p2_start_lba as usize) * SECTOR_SIZE;
    full_img[p2_byte_off..p2_byte_off + kvs_part_bytes.len()].copy_from_slice(&kvs_part_bytes);

    let out_path = if output.is_absolute() {
        output.to_path_buf()
    } else {
        root.join(output)
    };
    if let Some(parent) = out_path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(&out_path, &full_img)?;

    let creds_path = dist_dir.join("rpi5-mcp-credentials.json");
    write_credentials_file(
        &creds_path,
        &format!("https://{}/_mcp", ip),
        &token,
        &cert_pem,
    )?;

    println!("================================================================");
    println!("Raspberry Pi 5 SD image successfully created!");
    println!("  Image Path      : {} ({} MiB)", out_path.display(), full_img.len() / (1024 * 1024));
    println!("  Static IPv4     : {}/{} (GW: {}, NTP: {})", ip, prefix, gateway, ntp);
    println!("  MCP Endpoint    : https://{}/_mcp", ip);
    println!("  Credentials JSON: {}", creds_path.display());
    println!("================================================================");

    Ok(())
}

fn build_fat32_boot_partition(
    kernel_img: &[u8],
    dtb_bytes: &[u8],
    dtbo_d0_bytes: &[u8],
) -> Result<Vec<u8>> {
    let size_bytes = 64 * 1024 * 1024; // 64 MiB
    let mut buf = vec![0u8; size_bytes];

    {
        let mut cursor = Cursor::new(&mut buf[..]);
        let fmt_opts = FormatVolumeOptions::new()
            .fat_type(FatType::Fat32)
            .volume_label(*b"RPI5_HTTPD ");
        fatfs::format_volume(&mut cursor, fmt_opts).context("FAT32 format failed")?;
    }

    {
        let cursor = Cursor::new(&mut buf[..]);
        let fs = fatfs::FileSystem::new(cursor, FsOptions::new()).context("FAT32 mount failed")?;
        let root_dir = fs.root_dir();

        let config_txt = "\
# Raspberry Pi 5 Bare-Metal Unikernel HTTPS/MCP Server Configuration
[all]
arm_64bit=1
kernel=kernel_2712.img
kernel_address=0x80000
pciex4_reset=0
dtparam=pciex1
hdmi_force_hotplug=1
framebuffer_depth=32
disable_overscan=1
";
        let mut cfg_file = root_dir.create_file("config.txt")?;
        cfg_file.write_all(config_txt.as_bytes())?;
        cfg_file.flush()?;

        let mut kern_file = root_dir.create_file("kernel_2712.img")?;
        kern_file.write_all(kernel_img)?;
        kern_file.flush()?;

        let mut dtb_file = root_dir.create_file("bcm2712-rpi-5-b.dtb")?;
        dtb_file.write_all(dtb_bytes)?;
        dtb_file.flush()?;

        let overlays_dir = root_dir.create_dir("overlays")?;
        let mut dtbo_file = overlays_dir.create_file("bcm2712d0.dtbo")?;
        dtbo_file.write_all(dtbo_d0_bytes)?;
        dtbo_file.flush()?;
    }

    Ok(buf)
}

fn write_mbr_entry(entry: &mut [u8], status: u8, part_type: u8, lba_start: u32, sectors: u32) {
    entry.fill(0);
    entry[0] = status;
    // LBA 専用アクセス用の標準ダミー CHS (0xFE, 0xFF, 0xFF)
    entry[1..4].copy_from_slice(&[0xFE, 0xFF, 0xFF]);
    entry[4] = part_type;
    entry[5..8].copy_from_slice(&[0xFE, 0xFF, 0xFF]);
    entry[8..12].copy_from_slice(&lba_start.to_le_bytes());
    entry[12..16].copy_from_slice(&sectors.to_le_bytes());
}

fn fetch_or_cached_pi5_fw(
    cache: &Path,
    name: &str,
    expected: &str,
    offline: bool,
) -> Result<Vec<u8>> {
    const REV: &str = "12de368723b8825d0b06e2227ada0fa5680b55b0";
    let path = cache.join(name);
    let cached = path.try_exists()?;
    let data = if cached {
        fs::read(&path)?
    } else {
        if offline {
            bail!("Missing offline firmware: {}", path.display());
        }
        let url =
            format!("https://raw.githubusercontent.com/raspberrypi/firmware/{REV}/boot/{name}");
        println!("  -> Downloading {url} ...");
        let output = Command::new(if cfg!(windows) { "curl.exe" } else { "curl" })
            .args(["-q", "-fsSL", "--retry", "2", "--max-time", "60", &url])
            .output()
            .context("Cannot run curl")?;
        if !output.status.success() {
            bail!(
                "Failed to download {url}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
        output.stdout
    };
    if format!("{:x}", Sha256::digest(&data)) != expected {
        bail!(
            "Firmware SHA-256 mismatch: {} (expected {expected})",
            path.display()
        );
    }
    if !cached {
        fs::write(&path, &data)?;
    }
    Ok(data)
}

fn generate_bootstrap_self_signed_cert(ips: &[Ipv4Addr]) -> Result<(String, String)> {
    let mut params = CertificateParams::new(vec!["localhost".to_string(), "unikernel.local".to_string()])?;
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "Unikernel Bare-Metal HTTPS/MCP Server");
    params.distinguished_name = dn;
    for &ip in ips {
        params.subject_alt_names.push(SanType::IpAddress(ip.into()));
    }

    let key_pair = KeyPair::generate()?;
    let cert = params.self_signed(&key_pair)?;
    Ok((cert.pem(), key_pair.serialize_pem()))
}

fn generate_random_hex_token() -> String {
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

fn default_welcome_html(platform_label: &str) -> String {
    format!(
        r#"<!doctype html>
<html lang="ja">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Bare-Metal Unikernel HTTPS Server</title>
  <style>
    body {{ font-family: system-ui, sans-serif; background: #0f172a; color: #f8fafc; max-width: 720px; margin: 4rem auto; padding: 0 1.5rem; line-height: 1.7; }}
    .card {{ background: #1e293b; border: 1px solid #334155; border-radius: 12px; padding: 2rem; }}
    h1 {{ margin-top: 0; color: #38bdf8; font-size: 1.6rem; }}
    code {{ background: #0f172a; padding: 0.2rem 0.5rem; border-radius: 6px; color: #7dd3fc; }}
  </style>
</head>
<body>
  <div class="card">
    <h1>Bare-Metal Unikernel HTTPS Server</h1>
    <p>このページは汎用OSを介さず、<strong>{platform_label}</strong> 上で直接稼働する Rust <code>#![no_std]</code> Webサーバーから TLS 1.3 で配信されています。</p>
    <p>ページの追加・更新・削除および TLS 証明書の入れ替えは <code>/_mcp</code> エンドポイント（MCP Streamable HTTP）経由でのみ行えます。</p>
  </div>
</body>
</html>
"#
    )
}

fn write_credentials_file(
    path: &Path,
    endpoint: &str,
    token: &str,
    bootstrap_cert_pem: &str,
) -> Result<()> {
    let doc = serde_json::json!({
        "mcp_endpoint": endpoint,
        "bearer_token": token,
        "bootstrap_cert_pem_path": path.with_extension("bootstrap-cert.pem")
            .display().to_string().replace('\\', "/"),
    });
    fs::write(path, serde_json::to_vec_pretty(&doc)?)?;
    fs::write(path.with_extension("bootstrap-cert.pem"), bootstrap_cert_pem)?;
    Ok(())
}

fn find_llvm_objcopy() -> Result<PathBuf> {
    let out = Command::new("rustc")
        .args(["--print", "sysroot"])
        .output()
        .context("Failed to run `rustc --print sysroot`")?;
    let sysroot = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
    let host_out = Command::new("rustc").arg("-vV").output()?;
    let vv = String::from_utf8_lossy(&host_out.stdout);
    let host_triple = vv
        .lines()
        .find_map(|l| l.strip_prefix("host: "))
        .unwrap_or("x86_64-pc-windows-msvc")
        .trim();

    let candidate = sysroot
        .join("lib")
        .join("rustlib")
        .join(host_triple)
        .join("bin")
        .join(if cfg!(windows) {
            "llvm-objcopy.exe"
        } else {
            "llvm-objcopy"
        });
    if candidate.exists() {
        return Ok(candidate);
    }
    bail!(
        "llvm-objcopy not found at {}. Run `rustup component add llvm-tools-preview`.",
        candidate.display()
    )
}

fn find_qemu_aarch64() -> Result<PathBuf> {
    if let Ok(out) = Command::new("qemu-system-aarch64").arg("--version").output()
        && out.status.success()
    {
        return Ok(PathBuf::from("qemu-system-aarch64"));
    }
    let win_default = PathBuf::from(r"C:\Program Files\qemu\qemu-system-aarch64.exe");
    if win_default.exists() {
        return Ok(win_default);
    }
    bail!("qemu-system-aarch64 not found on PATH or C:\\Program Files\\qemu")
}

fn spawn_qemu_background(
    root: &Path,
    qemu_bin: &Path,
    kernel_elf: &Path,
    disk_path: &Path,
    nvme_disk_path: Option<&Path>,
    http_port: u16,
    https_port: u16,
    uart_log_path: &Path,
) -> Result<std::process::Child> {
    use std::process::Stdio;
    let log_file = fs::File::create(uart_log_path)?;
    let err_file = log_file.try_clone()?;
    let mut args: Vec<String> = vec![
        "-M".into(),
        "virt".into(),
        "-cpu".into(),
        "cortex-a76".into(),
        "-m".into(),
        "512M".into(),
        "-nographic".into(),
        "-global".into(),
        "virtio-mmio.force-legacy=false".into(),
        "-object".into(),
        "rng-builtin,id=rng0".into(),
        "-device".into(),
        "virtio-rng-device,rng=rng0".into(),
        "-drive".into(),
        format!("file={},if=none,format=raw,id=hd0", disk_path.display()),
        "-device".into(),
        "virtio-blk-device,drive=hd0".into(),
        "-netdev".into(),
        format!(
            "user,id=net0,hostfwd=tcp:127.0.0.1:{}-:80,hostfwd=tcp:127.0.0.1:{}-:443",
            http_port, https_port
        ),
        "-device".into(),
        "virtio-net-device,netdev=net0".into(),
        "-kernel".into(),
        kernel_elf.to_string_lossy().into_owned(),
    ];
    if let Some(nvme_path) = nvme_disk_path {
        args.push("-drive".into());
        args.push(format!("file={},if=none,format=raw,id=nvme0", nvme_path.display()));
        args.push("-device".into());
        args.push("nvme,serial=deadbeef,drive=nvme0".into());
    }
    Command::new(qemu_bin)
        .current_dir(root)
        .args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::from(log_file))
        .stderr(Stdio::from(err_file))
        .spawn()
        .context("Failed to spawn background QEMU")
}

/// 指定したルート証明書 (`pinned_ca_pem`) のみを信頼する厳格な TLS 1.3 クライアントで HTTPS リクエストを送受信する
fn send_verified_https_request(
    port: u16,
    pinned_ca_pem: &[u8],
    raw_http_req: &[u8],
) -> Result<(u16, String, String)> {
    use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
    use rustls_pki_types::pem::PemObject;
    use rustls_pki_types::{CertificateDer, ServerName};
    use std::io::Read;
    use std::net::{SocketAddr, TcpStream};
    use std::sync::Arc;
    use std::time::Duration;

    let mut roots = RootCertStore::empty();
    for item in CertificateDer::pem_slice_iter(pinned_ca_pem) {
        roots.add(item.context("Invalid CA cert PEM")?)?;
    }

    let provider = Arc::new(rustls_rustcrypto::provider());
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth();

    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let tcp = TcpStream::connect_timeout(&addr, Duration::from_secs(3))?;
    tcp.set_read_timeout(Some(Duration::from_secs(5)))?;
    tcp.set_write_timeout(Some(Duration::from_secs(5)))?;

    let server_name = ServerName::try_from("localhost")?;
    let conn = ClientConnection::new(Arc::new(cfg), server_name)?;
    let mut tls_stream = StreamOwned::new(conn, tcp);

    tls_stream.write_all(raw_http_req)?;
    tls_stream.flush()?;

    let mut resp_bytes = Vec::new();
    let _ = tls_stream.read_to_end(&mut resp_bytes);
    if resp_bytes.is_empty() {
        bail!("Empty HTTPS response");
    }

    let resp_str = String::from_utf8_lossy(&resp_bytes).to_string();
    let (hdr_part, body_part) = resp_str
        .split_once("\r\n\r\n")
        .context("Malformed HTTP response from server")?;
    let status_code: u16 = hdr_part
        .lines()
        .next()
        .unwrap_or("")
        .split_whitespace()
        .nth(1)
        .unwrap_or("0")
        .parse()
        .unwrap_or(0);

    Ok((status_code, hdr_part.to_string(), body_part.to_string()))
}

fn send_plain_http80_request(port: u16, raw_http_req: &[u8]) -> Result<(u16, String)> {
    use std::io::Read;
    use std::net::{SocketAddr, TcpStream};
    use std::time::Duration;

    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let mut tcp = TcpStream::connect_timeout(&addr, Duration::from_secs(3))?;
    tcp.set_read_timeout(Some(Duration::from_secs(3)))?;
    tcp.write_all(raw_http_req)?;
    let mut buf = Vec::new();
    let _ = tcp.read_to_end(&mut buf);
    let s = String::from_utf8_lossy(&buf).to_string();
    let code: u16 = s
        .lines()
        .next()
        .unwrap_or("")
        .split_whitespace()
        .nth(1)
        .unwrap_or("0")
        .parse()
        .unwrap_or(0);
    Ok((code, s))
}

fn wait_until_https_ready(https_port: u16, ca_pem: &[u8]) -> Result<()> {
    let req = b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    for _ in 0..40 {
        if let Ok((200, _, _)) = send_verified_https_request(https_port, ca_pem, req) {
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
    bail!(
        "Timed out waiting for Unikernel HTTPS server on port {}",
        https_port
    )
}

fn run_automated_qemu_e2e(root: &Path) -> Result<()> {
    let test_token = "e2e-verified-bearer-token-9876543210abcdef";
    let https_port = 18443u16;
    let kernel_elf = build_qemu_artifacts(root, true, Some(test_token), https_port)?;
    let qemu_bin = find_qemu_aarch64()?;
    let dist_dir = root.join("dist");
    let disk_path = dist_dir.join("qemu-storage.img");
    let bootstrap_ca_path = dist_dir.join("qemu-mcp-credentials.bootstrap-cert.pem");
    let bootstrap_ca_pem = fs::read(&bootstrap_ca_path)?;
    let uart_log = dist_dir.join("qemu-e2e-uart.log");

    let http_port = 18080u16;

    println!("[E2E 1/9] Booting bare-metal Unikernel on QEMU AArch64 (SD-only mode)...");
    let mut child = spawn_qemu_background(
        root,
        &qemu_bin,
        &kernel_elf,
        &disk_path,
        None,
        http_port,
        https_port,
        &uart_log,
    )?;

    let (new_cert_pem, new_key_pem) =
        generate_bootstrap_self_signed_cert(&[Ipv4Addr::new(127, 0, 0, 1)])?;

    let e2e_res = (|| -> Result<()> {
        wait_until_https_ready(https_port, &bootstrap_ca_pem)?;
        println!("  -> Server online and strict X.509 + TLS 1.3 handshake verified!");

        println!("[E2E 2/9] Verifying TCP/80 -> HTTPS 301 redirect & Open Redirect blocking...");
        let (c1, redir_hdrs) = send_plain_http80_request(
            http_port,
            b"GET /test-page HTTP/1.1\r\nHost: evil.example:80\r\nConnection: close\r\n\r\n",
        )?;
        if c1 != 301 || !redir_hdrs.contains(&format!("Location: https://127.0.0.1:{https_port}/test-page\r\n")) {
            bail!("Unexpected HTTP 80 redirect response:\n{}", redir_hdrs);
        }

        let (c2, open_redir_hdrs) = send_plain_http80_request(
            http_port,
            b"GET //evil.example/phish HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )?;
        if c2 != 301 || open_redir_hdrs.contains("evil.example") {
            bail!("Open redirect was not blocked:\n{}", open_redir_hdrs);
        }
        println!("  -> TCP/80 redirect and Open Redirect defense passed!");

        println!("[E2E 3/9] Verifying MCP auth (401), per-IP rate-limit (429), non-lockout of valid admin (H1), & pre-body rejection (H5)...");
        // 3a. Authorization ヘッダなしは 401 になるがロックアウトを発火しない
        let (no_hdr_code, _, _) = send_verified_https_request(
            https_port,
            &bootstrap_ca_pem,
            b"POST /_mcp HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
        )?;
        if no_hdr_code != 401 {
            bail!("Expected 401 for missing Authorization, got {}", no_hdr_code);
        }

        // 3b. H5検証: 5 MiB の巨大 Content-Length を宣言して本文を送らなくても、不正トークンならヘッダ到着時点で即座に 401 で切断される
        let (prebody_code, _, _) = send_verified_https_request(
            https_port,
            &bootstrap_ca_pem,
            b"POST /_mcp HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer wrong-token-1\r\nContent-Length: 5000000\r\nConnection: close\r\n\r\n",
        )?;
        if prebody_code != 401 {
            bail!("Expected immediate 401 before body upload (H5), got {}", prebody_code);
        }

        // 3c. 直後の同一IPからの不正トークン試行は 429 Too Many Requests でレート制限される
        let (rl_code, _, _) = send_verified_https_request(
            https_port,
            &bootstrap_ca_pem,
            b"POST /_mcp HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer wrong-token-2\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
        )?;
        if rl_code != 429 {
            bail!("Expected 429 rate-limit right after failed token auth, got {}", rl_code);
        }

        // 3d. H1検証: クールダウン中 (スリープなし!) であっても、正規の Bearer トークンを持つ管理者は締め出されず次のステップ 4 が即座に成功する!
        println!("  -> 401, pre-body 5MB rejection (H5), 429 rate-limit, and zero admin lockout (H1) verified!");

        println!("[E2E 4/9] Deploying new static page `/ai-page.html` via MCP `put_file`...");
        let put_body = r#"{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"put_file","arguments":{"path":"/ai-page.html","content":"<!doctype html><h1>Deployed via MCP over TLS 1.3!</h1>"}}}"#;
        let put_http = format!(
            "POST /_mcp HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            test_token,
            put_body.len(),
            put_body
        );
        let (put_st, _, put_resp) =
            send_verified_https_request(https_port, &bootstrap_ca_pem, put_http.as_bytes())?;
        if put_st != 200 || !put_resp.contains("\"isError\":false") {
            bail!("MCP put_file failed ({}): {}", put_st, put_resp);
        }

        let (get_st, get_hdrs, fetched_page) = send_verified_https_request(
            https_port,
            &bootstrap_ca_pem,
            b"GET /ai-page.html HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )?;
        if get_st != 200
            || !fetched_page.contains("Deployed via MCP over TLS 1.3!")
            || !get_hdrs.contains("Strict-Transport-Security:")
            || get_hdrs.contains("includeSubDomains")
            || !get_hdrs.contains("script-src 'self';")
        {
            bail!("Fetched page mismatch ({}): {}", get_st, fetched_page);
        }
        let etag = get_hdrs
            .lines()
            .find_map(|line| line.strip_prefix("ETag: "))
            .context("Missing ETag")?;
        let conditional = format!(
            "GET /ai-page.html HTTP/1.1\r\nHost: localhost\r\nIf-None-Match: \"old\", W/{etag}\r\nConnection: close\r\n\r\n"
        );
        let (code, headers, body) =
            send_verified_https_request(https_port, &bootstrap_ca_pem, conditional.as_bytes())?;
        let length = format!("Content-Length: {}", fetched_page.len());
        if code != 304 || !body.is_empty() || !headers.lines().any(|line| line == length) {
            bail!("Invalid conditional GET response: {headers}");
        }
        println!("  -> MCP deployment, TLS 1.3, HSTS, CSP and conditional GET passed!");

        println!("[E2E 5/9] Hot-reloading TLS server certificate via MCP `update_tls_cert`...");
        let cert_escaped = new_cert_pem.replace('\r', "").replace('\n', "\\n");
        let key_escaped = new_key_pem.replace('\r', "").replace('\n', "\\n");
        let tls_body = format!(
            r#"{{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{{"name":"update_tls_cert","arguments":{{"cert_pem":"{}","key_pem":"{}"}}}}}}"#,
            cert_escaped, key_escaped
        );
        let tls_http = format!(
            "POST /_mcp HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            test_token,
            tls_body.len(),
            tls_body
        );
        let (tls_st, _, tls_resp) =
            send_verified_https_request(https_port, &bootstrap_ca_pem, tls_http.as_bytes())?;
        if tls_st != 200 || !tls_resp.contains("reloaded") {
            bail!("MCP update_tls_cert failed ({}): {}", tls_st, tls_resp);
        }

        // 古い CA では TLS ハンドシェイク検証エラーになり、新しい CA では成功することを確認
        if send_verified_https_request(
            https_port,
            &bootstrap_ca_pem,
            b"GET /ai-page.html HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .is_ok()
        {
            bail!("Old bootstrap certificate was unexpectedly still accepted!");
        }
        let (new_st, _, new_body) = send_verified_https_request(
            https_port,
            new_cert_pem.as_bytes(),
            b"GET /ai-page.html HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )?;
        if new_st != 200 || !new_body.contains("Deployed via MCP over TLS 1.3!") {
            bail!("HTTPS fetch with rotated cert failed");
        }
        println!("  -> Zero-downtime TLS certificate hot-reload strictly verified!");

        println!("[E2E 6/9] Querying live runtime metrics via MCP `get_server_status`...");
        let st_body = r#"{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"get_server_status","arguments":{"log_lines":8}}}"#;
        let st_http = format!(
            "POST /_mcp HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            test_token,
            st_body.len(),
            st_body
        );
        let (_, _, status_resp) =
            send_verified_https_request(https_port, new_cert_pem.as_bytes(), st_http.as_bytes())?;
        if !status_resp.contains("memory_heap")
            || !status_resp.contains("\\\"generation\\\": 3")
            || !status_resp.contains("\\\"backend\\\": \\\"virtio-blk (sd)\\\"")
        {
            bail!("Unexpected get_server_status output: {}", status_resp);
        }
        println!("  -> Heap allocator stats, SD fallback backend, and storage generation=3 verified!");

        Ok(())
    })();

    let _ = child.kill();
    let _ = child.wait();
    if let Err(e) = e2e_res {
        if let Ok(log_txt) = fs::read_to_string(&uart_log) {
            eprintln!("--- QEMU UART LOG ---\n{}\n---------------------", log_txt);
        }
        return Err(e);
    }

    println!("[E2E 7/9] Simulating power-loss reboot & verifying SD A/B storage persistence...");
    let mut child2 = spawn_qemu_background(
        root,
        &qemu_bin,
        &kernel_elf,
        &disk_path,
        None,
        http_port,
        https_port,
        &uart_log,
    )?;
    let reboot_res = (|| -> Result<()> {
        wait_until_https_ready(https_port, new_cert_pem.as_bytes())?;
        let (code, _, persisted_page) = send_verified_https_request(
            https_port,
            new_cert_pem.as_bytes(),
            b"GET /ai-page.html HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )?;
        if code != 200 || !persisted_page.contains("Deployed via MCP over TLS 1.3!") {
            bail!("Persisted page missing after reboot: {}", persisted_page);
        }
        println!("  -> Reboot persistence of both `/ai-page.html` and rotated TLS cert verified!");
        Ok(())
    })();
    let _ = child2.kill();
    let _ = child2.wait();
    reboot_res?;

    // =========================================================================
    // NVMe SSD 併用モード (SD からブート設定引き継ぎ -> 未フォーマット PCIe NVMe SSD 自動初期化 & 永続化検証)
    // =========================================================================
    println!("[E2E 8/9] Booting with fresh SD + blank 64 MiB PCIe NVMe SSD (auto-bootstrap test)...");
    let _ = build_qemu_artifacts(root, true, Some(test_token), https_port)?;
    let nvme_bootstrap_ca = fs::read(&bootstrap_ca_path)?;
    let nvme_disk_path = dist_dir.join("qemu-nvme.img");
    fs::write(&nvme_disk_path, vec![0u8; 64 * 1024 * 1024])?;

    let mut child_nvme1 = spawn_qemu_background(
        root,
        &qemu_bin,
        &kernel_elf,
        &disk_path,
        Some(&nvme_disk_path),
        http_port,
        https_port,
        &uart_log,
    )?;
    let nvme_phase1 = (|| -> Result<()> {
        wait_until_https_ready(https_port, &nvme_bootstrap_ca)?;

        // `get_server_status` の backend が `nvme (...)` になっていることを確認
        let st_body = r#"{"jsonrpc":"2.0","id":20,"method":"tools/call","params":{"name":"get_server_status","arguments":{"log_lines":12}}}"#;
        let st_http = format!(
            "POST /_mcp HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            test_token,
            st_body.len(),
            st_body
        );
        let (_, _, st_resp) =
            send_verified_https_request(https_port, &nvme_bootstrap_ca, st_http.as_bytes())?;
        if !st_resp.contains("\\\"backend\\\": \\\"nvme (") {
            bail!("Expected NVMe backend in get_server_status, got: {}", st_resp);
        }

        // MCP `put_file` で NVMe SSD へマルチTLSレコードサイズ (~96 KiB > 33 KiB バックプレッシャー閾値) の Web ページを書き込み (M2ストリーミング検証)
        let large_marker = "<!-- M2-STREAMING-END-MARKER -->";
        let large_html = format!(
            "<!doctype html><h1>Stored on PCIe NVMe SSD!</h1><p>{}</p>{}",
            "A".repeat(96 * 1024),
            large_marker
        );
        let put_body = format!(
            r#"{{"jsonrpc":"2.0","id":21,"method":"tools/call","params":{{"name":"put_file","arguments":{{"path":"/資料 1/index.html","content":"{}"}}}}}}"#,
            large_html
        );
        let put_http = format!(
            "POST /_mcp HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            test_token,
            put_body.len(),
            put_body
        );
        let (put_st, _, put_resp) =
            send_verified_https_request(https_port, &nvme_bootstrap_ca, put_http.as_bytes())?;
        if put_st != 200 || !put_resp.contains("\"isError\":false") {
            bail!("NVMe MCP put_file failed ({}): {}", put_st, put_resp);
        }

        let (get_st, _, page) = send_verified_https_request(
            https_port,
            &nvme_bootstrap_ca,
            b"GET /%E8%B3%87%E6%96%99%201/?v=1 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )?;
        if get_st != 200
            || !page.contains("Stored on PCIe NVMe SSD!")
            || !page.ends_with(large_marker)
            || page.len() != large_html.len()
        {
            bail!(
                "NVMe served page mismatch: len={} (expected {})",
                page.len(),
                large_html.len()
            );
        }
        println!("  -> Blank PCIe NVMe SSD auto-formatted & 96 KiB zero-copy streaming response (M2) verified!");
        Ok(())
    })();
    let _ = child_nvme1.kill();
    let _ = child_nvme1.wait();
    if let Err(e) = nvme_phase1 {
        if let Ok(log_txt) = fs::read_to_string(&uart_log) {
            eprintln!("--- QEMU NVMe UART LOG ---\n{}\n--------------------------", log_txt);
        }
        return Err(e);
    }

    println!("[E2E 9/9] Rebooting with SD + NVMe SSD & verifying NVMe persistence + zero SD writes...");
    // SD 側イメージには一切書き込みが発生しておらず generation=1 のままであることを検証
    {
        let sd_bytes = fs::read(&disk_path)?;
        let sd_check = AtomicStore::mount(MemBlockDevice::from_bytes(sd_bytes))
            .map_err(|e| anyhow::anyhow!("SD mount check failed: {:?}", e))?;
        if sd_check.generation() != 1 || sd_check.get_file("/資料 1/index.html").is_ok() {
            bail!(
                "SD card was unexpectedly modified while NVMe SSD was attached (gen={})",
                sd_check.generation()
            );
        }
    }

    let mut child_nvme2 = spawn_qemu_background(
        root,
        &qemu_bin,
        &kernel_elf,
        &disk_path,
        Some(&nvme_disk_path),
        http_port,
        https_port,
        &uart_log,
    )?;
    let nvme_phase2 = (|| -> Result<()> {
        wait_until_https_ready(https_port, &nvme_bootstrap_ca)?;
        let (code, _, page) = send_verified_https_request(
            https_port,
            &nvme_bootstrap_ca,
            b"GET /%E8%B3%87%E6%96%99%201/index.html HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )?;
        if code != 200 || !page.contains("Stored on PCIe NVMe SSD!") {
            bail!("NVMe persisted page missing after reboot: {}", page);
        }
        println!("  -> NVMe SSD reboot persistence verified AND SD card confirmed 100% untouched (generation=1)!");
        Ok(())
    })();
    let _ = child_nvme2.kill();
    let _ = child_nvme2.wait();
    if let Ok(log_txt) = fs::read_to_string(&uart_log) {
        println!("--- QEMU Bare-Metal NVMe Boot Log (Excerpt) ---");
        for line in log_txt.lines().take(15) {
            println!("  {}", line);
        }
    }
    let _ = fs::remove_file(&uart_log);
    let _ = fs::remove_file(&nvme_disk_path);
    nvme_phase2?;

    println!("================================================================");
    println!("ALL 9 LIVE QEMU BARE-METAL E2E CHECKS (SD + PCIe NVMe) PASSED!");
    println!("================================================================");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_weak_or_unusable_tokens() {
        for value in ["abc", &"a".repeat(32), &format!("{}\nX", "a".repeat(32))] {
            let args = TokenArgs {
                token: Some(value.into()),
                token_file: None,
            };
            assert!(args.resolve().is_err());
        }
        assert!(
            Cli::try_parse_from(["xtask", "build-qemu", "--token", "x", "--token-file", "y",])
                .is_err()
        );
    }

    #[test]
    fn credentials_and_cached_firmware() -> Result<()> {
        let dir = std::env::temp_dir().join(format!("httpd-test-{}", rand::random::<u64>()));
        fs::create_dir(&dir)?;
        let input = dir.join("input");
        let token = "0123456789abcdef0123456789abcd\"\\";
        fs::write(&input, format!("{token}\r\n"))?;
        let args = TokenArgs {
            token: None,
            token_file: Some(input.clone()),
        };
        assert_eq!(args.resolve()?.as_deref(), Some(token));
        let output = dir.join("credentials.json");
        write_credentials_file(&output, "https://localhost/_mcp", token, "cert")?;
        let doc: serde_json::Value = serde_json::from_slice(&fs::read(output)?)?;
        assert_eq!(doc["bearer_token"], token);
        let hash = format!("{:x}", Sha256::digest(fs::read(&input)?));
        assert!(fetch_or_cached_pi5_fw(&dir, "input", &hash, true).is_ok());
        fs::write(input, b"corrupt")?;
        assert!(fetch_or_cached_pi5_fw(&dir, "input", &hash, true).is_err());
        assert!(fetch_or_cached_pi5_fw(&dir, "missing", &hash, true).is_err());
        fs::remove_dir_all(dir)?;
        Ok(())
    }
}
