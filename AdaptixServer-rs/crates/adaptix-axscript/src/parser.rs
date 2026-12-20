use crate::types::{
    ArgumentDef, FileArgInfo, ParsedCommand, ResolvedCommand, ARG_TYPE_BOOL, ARG_TYPE_FILE,
    ARG_TYPE_INT, ARG_TYPE_STRING,
};
use serde_json::Value;
use std::collections::HashMap;

pub fn tokenize(cmdline: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut token = String::new();
    let mut in_quotes = false;
    let chars: Vec<char> = cmdline.chars().collect();
    let len = chars.len();
    let mut i = 0;

    while i < len {
        let c = chars[i];
        if c == ' ' && !in_quotes {
            if !token.is_empty() {
                tokens.push(std::mem::take(&mut token));
            }
            i += 1;
            continue;
        }
        if c == '"' {
            in_quotes = !in_quotes;
            i += 1;
            continue;
        }
        if c == '\\' {
            let mut num_bs = 0;
            while i < len && chars[i] == '\\' {
                num_bs += 1;
                i += 1;
            }
            if i < len && chars[i] == '"' {
                for _ in 0..(num_bs / 2) {
                    token.push('\\');
                }
                if num_bs % 2 == 0 {
                    in_quotes = !in_quotes;
                } else {
                    token.push('"');
                }
                i += 1;
            } else {
                for _ in 0..num_bs {
                    token.push('\\');
                }
            }
            continue;
        }
        token.push(c);
        i += 1;
    }

    if !token.is_empty() {
        tokens.push(token);
    }
    tokens
}

pub fn parse_command(cmdline: &str, resolved: &ResolvedCommand) -> Result<ParsedCommand, String> {
    let tokens = tokenize(cmdline);
    if tokens.is_empty() {
        return Err("empty command line".into());
    }

    let mut result = ParsedCommand {
        command: tokens[0].clone(),
        ..Default::default()
    };
    result
        .args
        .insert("command".into(), Value::String(tokens[0].clone()));

    let (cmd_def, arg_tokens): (&crate::types::CommandDef, &[String]) =
        if let Some(ref sub) = resolved.subcommand {
            if tokens.len() < 2 {
                return Err(format!("subcommand required for '{}'", tokens[0]));
            }
            result.subcommand = Some(tokens[1].clone());
            result
                .args
                .insert("subcommand".into(), Value::String(tokens[1].clone()));
            (sub, &tokens[2..])
        } else {
            (&resolved.command, &tokens[1..])
        };

    let mut parsed_args_map: HashMap<String, String> = HashMap::new();
    let mut last_key = String::new();
    let mut i = 0;

    while i < arg_tokens.len() {
        let arg = &arg_tokens[i];
        let mut is_wide_args = true;

        for command_arg in &cmd_def.args {
            if command_arg.flag {
                if command_arg.arg_type == ARG_TYPE_BOOL && command_arg.mark == *arg {
                    parsed_args_map.insert(command_arg.mark.clone(), "true".into());
                    last_key = command_arg.mark.clone();
                    is_wide_args = false;
                    break;
                } else if command_arg.mark == *arg && i + 1 < arg_tokens.len() {
                    i += 1;
                    parsed_args_map.insert(command_arg.name.clone(), arg_tokens[i].clone());
                    last_key = command_arg.name.clone();
                    is_wide_args = false;
                    break;
                }
            } else if !parsed_args_map.contains_key(&command_arg.name) {
                parsed_args_map.insert(command_arg.name.clone(), arg.clone());
                last_key = command_arg.name.clone();
                is_wide_args = false;
                break;
            }
        }

        if is_wide_args && !last_key.is_empty() {
            let mut wide = String::new();
            for j in i..arg_tokens.len() {
                wide.push(' ');
                wide.push_str(&arg_tokens[j]);
            }
            if let Some(prev) = parsed_args_map.get_mut(&last_key) {
                prev.push_str(&wide);
            }
            break;
        }
        i += 1;
    }

    for command_arg in &cmd_def.args {
        let name_key = if command_arg.arg_type == ARG_TYPE_BOOL {
            &command_arg.mark
        } else {
            &command_arg.name
        };

        if let Some(val) = parsed_args_map.get(name_key) {
            match command_arg.arg_type.as_str() {
                ARG_TYPE_STRING => {
                    result
                        .args
                        .insert(command_arg.name.clone(), Value::String(val.clone()));
                }
                ARG_TYPE_INT => {
                    let int_val = val.trim().parse::<i64>().map_err(|_| {
                        format!(
                            "invalid integer value for argument '{}': {}",
                            command_arg.name, val
                        )
                    })?;
                    result
                        .args
                        .insert(command_arg.name.clone(), Value::Number(int_val.into()));
                }
                ARG_TYPE_BOOL => {
                    result
                        .args
                        .insert(command_arg.mark.clone(), Value::Bool(val == "true"));
                }
                ARG_TYPE_FILE => {
                    result.file_args.push(FileArgInfo {
                        arg_name: command_arg.name.clone(),
                        original_path: val.clone(),
                        required: command_arg.required,
                    });
                    result.args.insert(command_arg.name.clone(), Value::Null);
                }
                _ => {}
            }
        } else if command_arg.required {
            apply_default_or_err(command_arg, &mut result)?;
        }
    }

    if !cmd_def.message.is_empty() {
        let mut msg = cmd_def.message.clone();
        for (k, v) in &parsed_args_map {
            let param = format!("<{}>", k);
            if msg.contains(&param) {
                msg = msg.replace(&param, v);
            }
        }
        result.message = msg.clone();
        result.args.insert("message".into(), Value::String(msg));
    }

    Ok(result)
}

fn apply_default_or_err(arg: &ArgumentDef, result: &mut ParsedCommand) -> Result<(), String> {
    let Some(ref def) = arg.default_value else {
        return Err(format!("missing required argument: {}", arg.name));
    };
    if !arg.default_used && def.is_null() {
        return Err(format!("missing required argument: {}", arg.name));
    }
    match arg.arg_type.as_str() {
        ARG_TYPE_STRING => {
            if let Some(s) = def.as_str() {
                result
                    .args
                    .insert(arg.name.clone(), Value::String(s.to_string()));
                Ok(())
            } else {
                Err(format!("missing required argument: {}", arg.name))
            }
        }
        ARG_TYPE_INT => {
            if let Some(n) = def.as_i64() {
                result.args.insert(arg.name.clone(), Value::Number(n.into()));
                Ok(())
            } else if let Some(f) = def.as_f64() {
                result
                    .args
                    .insert(arg.name.clone(), Value::Number((f as i64).into()));
                Ok(())
            } else {
                Err(format!("missing required argument: {}", arg.name))
            }
        }
        ARG_TYPE_BOOL => {
            if let Some(b) = def.as_bool() {
                result.args.insert(arg.mark.clone(), Value::Bool(b));
                Ok(())
            } else {
                Err(format!("missing required argument: {}", arg.name))
            }
        }
        _ => Err(format!("missing required argument: {}", arg.name)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{CommandDef, CommandGroup};

    #[test]
    fn tokenize_quotes_and_escapes() {
        assert_eq!(
            tokenize(r#"execute bof "/tmp/a b.o" -a "hello \"world\"""#),
            vec!["execute", "bof", "/tmp/a b.o", "-a", r#"hello "world""#]
        );
    }

    #[test]
    fn parse_flags_and_wide_args() {
        let cmd = CommandDef {
            name: "shell".into(),
            args: vec![ArgumentDef {
                arg_type: ARG_TYPE_STRING.into(),
                name: "cmd".into(),
                required: true,
                ..Default::default()
            }],
            ..Default::default()
        };
        let resolved = ResolvedCommand {
            group: CommandGroup::default(),
            command: cmd,
            subcommand: None,
            engine_id: 1,
        };
        let parsed = parse_command("shell ls -la /tmp", &resolved).unwrap();
        assert_eq!(parsed.args.get("cmd").unwrap().as_str(), Some("ls -la /tmp"));
    }
}
