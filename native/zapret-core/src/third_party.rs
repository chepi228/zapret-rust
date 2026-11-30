use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use std::{
    collections::{HashMap, HashSet},
    fmt::Write,
    fs,
    path::{Path, PathBuf},
};

#[derive(Deserialize)]
struct Metadata {
    packages: Vec<Package>,
    resolve: Resolve,
}

#[derive(Deserialize)]
struct Package {
    id: String,
    source: Option<String>,
    name: String,
    version: String,
    license: Option<String>,
    license_file: Option<PathBuf>,
    manifest_path: PathBuf,
}

#[derive(Deserialize)]
struct Resolve {
    nodes: Vec<Node>,
}

#[derive(Deserialize)]
struct Node {
    id: String,
    deps: Vec<Dependency>,
}

#[derive(Deserialize)]
struct Dependency {
    pkg: String,
    dep_kinds: Vec<DependencyKind>,
}

#[derive(Deserialize)]
struct DependencyKind {
    kind: Option<String>,
}

pub fn write_dependency_notices(
    metadata: &[u8],
    sysroot: &Path,
    output: &Path,
    roots: &[&str],
    title: &str,
) -> Result<()> {
    let Metadata {
        mut packages,
        resolve,
    } = serde_json::from_slice(metadata).context("Read Cargo dependency graph")?;
    let selected = release_dependencies(&packages, &resolve, roots)?;
    packages.retain(|package| package.source.is_some() && selected.contains(package.id.as_str()));
    packages.sort_by(|a, b| (&a.name, &a.version).cmp(&(&b.name, &b.version)));

    let mut index = format!(
        "{title}\n\nSource expressions are listed as declared by each crate. All license\n\
         alternatives supplied in its published source are retained below.\n\n"
    );
    let separator = "=".repeat(72);
    let mut seen_notices = HashSet::new();
    let mut notices = String::new();
    for package in &packages {
        // The GNU import library is published without its workspace notices.
        let owner = if package.name == "winapi-x86_64-pc-windows-gnu" && package.version == "0.4.0"
        {
            packages
                .iter()
                .find(|p| p.name == "winapi" && p.version == "0.3.9")
                .context("Missing winapi workspace license source")?
        } else {
            package
        };
        let files = notice_files(owner)?;
        ensure!(
            !files.is_empty(),
            "No notices found for {} {}",
            package.name,
            package.version
        );
        writeln!(
            index,
            "{} {} | {}",
            package.name,
            package.version,
            package.license.as_deref().unwrap_or_default()
        )?;
        writeln!(
            index,
            "  https://crates.io/crates/{}/{}",
            package.name, package.version
        )?;
        for path in files {
            let text = read_notice(&path)?;
            let content = format!("{}\n", text.trim_start_matches('\u{feff}').trim());
            let digest = crate::sha256(content.as_bytes()).to_ascii_lowercase();
            let short = &digest[..16];
            let name = path
                .file_name()
                .and_then(|name| name.to_str())
                .context("Invalid notice name")?;
            writeln!(index, "  {name}: {short}")?;
            if seen_notices.insert(digest.clone()) {
                writeln!(
                    notices,
                    "{separator}\nNotice {short}\n{separator}\n{content}"
                )?;
            }
        }
    }

    let library = sysroot.join("share/doc/rust/COPYRIGHT-library.html");
    let std_notices = read_notice(&library).context("Install the rust-docs toolchain component")?;
    let output_text = format!(
        "{index}\n{notices}\n{separator}\nRust standard library distribution notices (original HTML)\n{separator}\n{std_notices}"
    );
    crate::atomic_write(output, output_text.as_bytes())?;
    println!(
        "Collected {} locked crate notices and Rust standard library notices",
        packages.len()
    );
    Ok(())
}

fn release_dependencies(
    packages: &[Package],
    resolve: &Resolve,
    roots: &[&str],
) -> Result<HashSet<String>> {
    let nodes: HashMap<_, _> = resolve
        .nodes
        .iter()
        .map(|node| (node.id.as_str(), node))
        .collect();
    let mut pending: Vec<_> = packages
        .iter()
        .filter(|package| package.source.is_none() && roots.contains(&package.name.as_str()))
        .map(|package| package.id.as_str())
        .collect();
    ensure!(
        !roots.is_empty() && pending.len() == roots.len(),
        "Missing release crates in Cargo metadata"
    );
    let mut selected = HashSet::new();
    while let Some(id) = pending.pop() {
        if selected.insert(id.to_owned()) {
            let node = nodes
                .get(id)
                .context("Dependency missing from Cargo metadata")?;
            pending.extend(
                node.deps
                    .iter()
                    .filter(|dependency| {
                        dependency
                            .dep_kinds
                            .iter()
                            .any(|kind| kind.kind.as_deref() != Some("dev"))
                    })
                    .map(|dependency| dependency.pkg.as_str()),
            );
        }
    }
    Ok(selected)
}

fn notice_files(package: &Package) -> Result<Vec<PathBuf>> {
    let directory = package
        .manifest_path
        .parent()
        .context("Crate directory missing")?;
    let mut files = Vec::new();
    for entry in fs::read_dir(directory).with_context(|| format!("Read {}", directory.display()))? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().to_ascii_uppercase();
        let prefix = name.split(['.', '-', '_']).next().unwrap_or_default();
        if matches!(
            prefix,
            "LICENSE" | "LICENCE" | "COPYING" | "NOTICE" | "COPYRIGHT" | "UNLICENSE"
        ) && entry.path().is_file()
        {
            files.push(entry.path());
        }
    }
    files.sort();
    // Published grammers crates share the workspace licenses. Version 0.12.0
    // (including tl-parser 2.0.0) omitted both texts from its crate archives.
    if files.is_empty()
        && ((package.version == "0.12.0"
            && matches!(
                package.name.as_str(),
                "grammers-crypto"
                    | "grammers-mtproto"
                    | "grammers-mtsender"
                    | "grammers-session"
                    | "grammers-tl-gen"
                    | "grammers-tl-types"
            ))
            || (package.name == "grammers-tl-parser" && package.version == "2.0.0"))
    {
        let upstream =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../dev/upstream-licenses/grammers");
        files.extend(["LICENSE-APACHE", "LICENSE-MIT"].map(|n| upstream.join(n)));
    }
    // The pinned Luna Core crate omits the MIT text stored at its workspace root.
    if files.is_empty() && package.name == "luna-core" && package.version == "4.0.2" {
        files.push(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../licenses/LICENSE-Luna.txt"));
    }
    if let Some(path) = &package.license_file {
        let path = directory.join(path);
        if !files.contains(&path) {
            files.push(path);
        }
    }
    Ok(files)
}

fn read_notice(path: &Path) -> Result<String> {
    Ok(fs::read_to_string(path)
        .with_context(|| format!("Read {}", path.display()))?
        .replace("\r\n", "\n")
        .replace('\r', "\n"))
}
