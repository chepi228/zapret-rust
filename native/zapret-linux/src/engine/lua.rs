use anyhow::{Context, Result, bail, ensure};
use luna_core::{
    runtime::{Gc, Table, Value},
    version::LuaVersion,
    vm::{IntoValue, LuaError, Vm},
};
use std::path::Path;
use zapret_wincompat::dataplane::{DROP, MODIFY, PASS, PayloadKind, TcpPacket};

const SCRIPT_LIMIT: u64 = 256 * 1024;
const HEAP_LIMIT: usize = 16 * 1024 * 1024;
const INSTRUCTION_LIMIT: i64 = 100_000;
const SPLIT: u8 = 8;
const DISORDER: u8 = 9;
const CALLBACK: &str = "_zapret_packet_callback";

pub(super) enum Action {
    Pass,
    Drop,
    Replace(Vec<u8>),
    Split { reverse: bool },
}

pub(super) struct Lua {
    vm: Vm,
    split_positions: String,
}

impl Lua {
    pub(super) fn load(path: Option<&Path>, rule: &str, split_positions: String) -> Result<Self> {
        ensure!(valid_name(rule), "Недопустимое имя функции Lua: {rule}");
        let mut vm = Vm::sandbox(LuaVersion::Lua52)
            .open_base()
            .open_math()
            .open_string()
            .open_table()
            .with_memory_cap(HEAP_LIMIT)
            .build();
        vm.open_bit32();
        // The instruction limit must reach the Rust caller. File and dynamic
        // loaders are unnecessary in a packet callback.
        for global in [
            "pcall",
            "xpcall",
            "load",
            "loadstring",
            "loadfile",
            "dofile",
            "print",
            "collectgarbage",
            "getmetatable",
            "setmetatable",
        ] {
            set_global(&mut vm, global, Value::Nil)?;
        }
        for (global, verdict) in [
            ("VERDICT_PASS", PASS),
            ("VERDICT_MODIFY", MODIFY),
            ("VERDICT_DROP", DROP),
            ("VERDICT_SPLIT", SPLIT),
            ("VERDICT_DISORDER", DISORDER),
        ] {
            set_global(&mut vm, global, i64::from(verdict))?;
        }
        let native_rules = [
            ("pass", pass as Rule),
            ("drop", drop_packet as Rule),
            ("multisplit", split as Rule),
            ("multidisorder", disorder as Rule),
        ];
        for (name, callback) in native_rules {
            let function = vm.native(callback);
            set_global(&mut vm, name, function)?;
        }
        if let Some(path) = path {
            let source = zapret_core::read_bounded(path, SCRIPT_LIMIT)
                .with_context(|| format!("Не удалось прочитать сценарий Lua {}", path.display()))?;
            let chunk = vm.load(&source, b"@lua-init").map_err(|error| {
                anyhow::anyhow!("Ошибка компиляции {}: {error}", path.display())
            })?;
            run(&mut vm, Value::Closure(chunk), &[])?;
        }
        let wrapper = format!(
            "local rule = assert(type({rule}) == 'function' and {rule}, 'function {rule} is missing')\n\
             return function(desync)\n\
                 local result = rule(nil, desync)\n\
                 return result, desync.dis.payload\n\
             end"
        );
        let chunk = vm
            .load(wrapper.as_bytes(), b"=packet callback")
            .map_err(|error| anyhow::anyhow!("Не удалось подготовить функцию Lua: {error}"))?;
        let callback = run(&mut vm, Value::Closure(chunk), &[])?
            .first()
            .copied()
            .context("Интерпретатор не вернул функцию пакета")?;
        set_global(&mut vm, CALLBACK, callback)?;
        Ok(Self {
            vm,
            split_positions,
        })
    }

    pub(super) fn apply(
        &mut self,
        packet: &TcpPacket<'_>,
        kind: PayloadKind,
        mark: u32,
    ) -> Result<Action> {
        let vm = &mut self.vm;
        let encoded = vm.heap.new_table();
        insert(vm, encoded, c"payload", packet.payload().to_vec())?;
        let tcp = vm.heap.new_table();
        insert(vm, tcp, c"th_sport", i64::from(packet.source_port()))?;
        insert(vm, tcp, c"th_dport", i64::from(packet.destination_port()))?;
        insert(vm, tcp, c"th_seq", i64::from(packet.sequence()))?;
        insert(vm, tcp, c"th_flags", i64::from(packet.flags()))?;
        insert(vm, encoded, c"tcp", tcp)?;
        let arguments = vm.heap.new_table();
        insert(vm, arguments, c"pos", self.split_positions.as_str())?;
        let context = vm.heap.new_table();
        insert(vm, context, c"dis", encoded)?;
        insert(vm, context, c"arg", arguments)?;
        insert(vm, context, c"outgoing", true)?;
        insert(vm, context, c"l7payload", kind.name())?;
        insert(vm, context, c"src", packet.source().to_string())?;
        insert(vm, context, c"dst", packet.destination().to_string())?;
        insert(vm, context, c"fwmark", i64::from(mark))?;
        let key = vm.heap.intern(CALLBACK.as_bytes());
        let callback = vm.globals().get_str(key);
        let result = run(vm, callback, &[Value::Table(context)])?;
        let verdict = match result.first() {
            None | Some(Value::Nil) => PASS,
            Some(Value::Int(code)) => (*code).try_into().unwrap_or(u8::MAX),
            Some(Value::Float(code)) if (0.0..=255.0).contains(code) && code.fract() == 0.0 => {
                *code as u8
            }
            _ => u8::MAX,
        };
        Ok(match verdict {
            PASS => Action::Pass,
            DROP => Action::Drop,
            SPLIT => Action::Split { reverse: false },
            DISORDER => Action::Split { reverse: true },
            MODIFY => {
                let Some(Value::Str(replacement)) = result.get(1) else {
                    bail!("VERDICT_MODIFY требует строку в desync.dis.payload");
                };
                ensure!(
                    replacement.len() == packet.payload().len(),
                    "VERDICT_MODIFY должен сохранять длину данных TCP"
                );
                Action::Replace(replacement.as_bytes().to_vec())
            }
            _ => bail!("Функция Lua вернула неизвестный вердикт"),
        })
    }
}

type Rule = fn(&mut Vm, u32, u32) -> Result<u32, LuaError>;

fn pass(vm: &mut Vm, slot: u32, _: u32) -> Result<u32, LuaError> {
    Ok(vm.nat_return(slot, &[Value::Int(i64::from(PASS))]))
}

fn drop_packet(vm: &mut Vm, slot: u32, _: u32) -> Result<u32, LuaError> {
    Ok(vm.nat_return(slot, &[Value::Int(i64::from(DROP))]))
}

fn split(vm: &mut Vm, slot: u32, _: u32) -> Result<u32, LuaError> {
    Ok(vm.nat_return(slot, &[Value::Int(i64::from(SPLIT))]))
}

fn disorder(vm: &mut Vm, slot: u32, _: u32) -> Result<u32, LuaError> {
    Ok(vm.nat_return(slot, &[Value::Int(i64::from(DISORDER))]))
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name.bytes().enumerate().all(|(index, value)| {
            value == b'_' || value.is_ascii_alphabetic() || (index > 0 && value.is_ascii_digit())
        })
}

fn set_global(vm: &mut Vm, name: &str, value: impl IntoValue) -> Result<()> {
    vm.set_global(name, value)
        .map_err(|error| anyhow::anyhow!("{}", vm.error_text(&error)))
}

fn insert(
    vm: &mut Vm,
    table: Gc<Table>,
    key: &std::ffi::CStr,
    value: impl IntoValue,
) -> Result<()> {
    let value = value.into_value(vm);
    let key = Value::Str(vm.heap.intern(key.to_bytes()));
    // Both values were allocated by this VM. The table is exclusively
    // borrowed until it is attached to the callback arguments.
    unsafe { table.as_mut() }
        .set(&mut vm.heap, key, value)
        .map_err(|_| anyhow::anyhow!("Не удалось заполнить аргумент Lua"))
}

fn run(vm: &mut Vm, function: Value, arguments: &[Value]) -> Result<Vec<Value>> {
    vm.set_instr_budget(Some(INSTRUCTION_LIMIT));
    vm.set_memory_cap(Some(HEAP_LIMIT));
    vm.call_value(function, arguments)
        .map_err(|error| anyhow::anyhow!("Ошибка Lua: {}", vm.error_text(&error)))
}
