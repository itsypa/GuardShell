//! 系统用户与用户组管理（对应 SSH 管理器中的“用户管理”）。

use super::runner::{shell_quote, CommandError, OpResult, Runner, SecurityError};

#[derive(Clone, Debug, Default, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UserInfo {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
    pub group: String,
    pub description: String,
    pub shell: String,
    pub can_login: bool,
    pub system: bool,
}

#[derive(Clone, Debug, Default, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GroupInfo {
    pub name: String,
    pub gid: u32,
}

#[derive(Clone, Debug, Default)]
pub struct UserList {
    pub users: Vec<UserInfo>,
    pub groups: Vec<GroupInfo>,
}

const SCRIPT: &str = r#"echo "USERS"
getent passwd 2>/dev/null
echo "GROUPS"
getent group 2>/dev/null"#;

const NOLOGIN: &str = "/usr/sbin/nologin";
const LOGIN_SHELL: &str = "/bin/bash";

pub async fn list_users<R: Runner + ?Sized>(r: &R) -> Result<UserList, SecurityError> {
    let out = run(r, &format!("sh -c {}", shell_quote(SCRIPT)), "读取用户列表").await?;
    let mut list = UserList::default();
    let mut section = "";
    let mut gid_names = std::collections::HashMap::new();

    for line in out.lines() {
        let line = line.trim_end();
        match line {
            "USERS" => {
                section = "users";
                continue;
            }
            "GROUPS" => {
                section = "groups";
                continue;
            }
            _ => {}
        }
        if section == "groups" {
            let fields: Vec<&str> = line.split(':').collect();
            if fields.len() >= 3 {
                if let Ok(gid) = fields[2].parse::<u32>() {
                    gid_names
                        .entry(gid)
                        .or_insert_with(|| fields[0].to_string());
                    list.groups.push(GroupInfo {
                        name: fields[0].to_string(),
                        gid,
                    });
                }
            }
        } else if section == "users" {
            let fields: Vec<&str> = line.split(':').collect();
            if fields.len() < 7 {
                continue;
            }
            let Ok(uid) = fields[2].parse::<u32>() else {
                continue;
            };
            let Ok(gid) = fields[3].parse::<u32>() else {
                continue;
            };
            let shell = fields[6].to_string();
            let description = fields[4].split(',').next().unwrap_or("").to_string();
            list.users.push(UserInfo {
                name: fields[0].to_string(),
                uid,
                gid,
                group: gid_names
                    .get(&gid)
                    .cloned()
                    .unwrap_or_else(|| gid.to_string()),
                description,
                can_login: can_login(&shell),
                system: uid < 1000 && fields[0] != "root",
                shell,
            });
        }
    }
    // 第二遍补齐：组信息通常位于用户之后。
    for user in &mut list.users {
        if let Some(name) = gid_names.get(&user.gid) {
            user.group = name.clone();
        }
    }
    list.users.sort_by_key(|u| (u.uid, u.name.clone()));
    Ok(list)
}

fn can_login(shell: &str) -> bool {
    !matches!(
        shell.rsplit('/').next().unwrap_or(""),
        "nologin" | "false" | "sync" | "shutdown" | "halt"
    )
}

async fn run<R: Runner + ?Sized>(
    r: &R,
    command: &str,
    label: &str,
) -> Result<String, SecurityError> {
    r.run(command).await.map_err(|err| {
        SecurityError::Command(
            CommandError::new(label, err.output(), err.to_string())
                .with_status(err.status().map(|s| s as i32)),
        )
    })
}

async fn run_sudo<R: Runner + ?Sized>(
    r: &R,
    command: &str,
    label: &str,
) -> Result<String, SecurityError> {
    run(r, &format!("sudo -n {command}"), label).await
}

pub fn validate_username(name: &str) -> Result<(), String> {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return Err("用户名不能为空".into());
    };
    if !first.is_ascii_alphabetic() {
        return Err("用户名必须以字母开头".into());
    }
    if name.len() < 3 || name.len() > 32 {
        return Err("用户名长度必须在 3-32 个字符之间".into());
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err("用户名只能包含字母、数字、下划线和连字符".into());
    }
    Ok(())
}

pub fn validate_password(password: &str) -> Result<(), String> {
    if password.len() < 8 {
        return Err("密码至少 8 个字符".into());
    }
    if !password
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic())
    {
        return Err("密码必须以字母开头".into());
    }
    if password.len() > 128 {
        return Err("密码不能超过 128 个字符".into());
    }
    if password
        .chars()
        .any(|c| c == ':' || c == '\n' || c == '\r' || c.is_control())
    {
        return Err("密码不能包含冒号或控制字符".into());
    }
    Ok(())
}

pub fn validate_group(group: &str) -> Result<(), String> {
    let mut chars = group.chars();
    let Some(first) = chars.next() else {
        return Err("用户组不能为空".into());
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return Err("用户组必须以字母或下划线开头".into());
    }
    if group.len() > 32 {
        return Err("用户组名称不能超过 32 个字符".into());
    }
    if !group
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err("用户组只能包含字母、数字、下划线和连字符".into());
    }
    Ok(())
}

fn clean_description(desc: &str) -> String {
    desc.chars()
        .map(|c| {
            if c == ':' || c == ',' || c.is_control() {
                ' '
            } else {
                c
            }
        })
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(64)
        .collect()
}

pub struct AddUser<'a> {
    pub name: &'a str,
    pub password: &'a str,
    pub group: Option<&'a str>,
    pub description: &'a str,
    pub can_login: bool,
}

pub async fn add_user<R: Runner + ?Sized>(
    r: &R,
    req: AddUser<'_>,
) -> Result<OpResult, SecurityError> {
    validate_username(req.name).map_err(SecurityError::Other)?;
    validate_password(req.password).map_err(SecurityError::Other)?;
    let desc = clean_description(req.description);
    let shell = if req.can_login { LOGIN_SHELL } else { NOLOGIN };
    let mut command = format!(
        "useradd -m -s {} -c {}",
        shell_quote(shell),
        shell_quote(&desc)
    );
    if let Some(group) = req.group.filter(|g| !g.is_empty()) {
        validate_group(group).map_err(SecurityError::Other)?;
        command.push_str(&format!(" -g {}", shell_quote(group)));
    }
    command.push_str(&format!(" {}", shell_quote(req.name)));
    run_sudo(r, &command, "创建用户").await?;

    let input = format!("{}:{}\n", req.name, req.password);
    let password_result = r
        .run_with_stdin("sudo -n chpasswd", &input)
        .await
        .map_err(|err| {
            SecurityError::Command(
                CommandError::new("设置用户密码", err.output(), err.to_string())
                    .with_status(err.status().map(|s| s as i32)),
            )
        });
    if let Err(err) = password_result {
        let _ = run_sudo(
            r,
            &format!("userdel -r {}", shell_quote(req.name)),
            "回滚用户",
        )
        .await;
        return Err(SecurityError::Other(format!(
            "用户已创建但密码设置失败，已尝试回滚：{err}"
        )));
    }

    let mut res = OpResult::new(format!("用户 {} 已创建", req.name));
    res.add_step("useradd -m");
    res.add_step("chpasswd");
    Ok(res)
}

pub async fn set_password<R: Runner + ?Sized>(
    r: &R,
    name: &str,
    password: &str,
) -> Result<OpResult, SecurityError> {
    validate_username(name).map_err(SecurityError::Other)?;
    validate_password(password).map_err(SecurityError::Other)?;
    let input = format!("{name}:{password}\n");
    r.run_with_stdin("sudo -n chpasswd", &input)
        .await
        .map_err(|err| {
            SecurityError::Command(
                CommandError::new("修改密码", err.output(), err.to_string())
                    .with_status(err.status().map(|s| s as i32)),
            )
        })?;
    Ok(OpResult::new(format!("用户 {name} 的密码已更新")))
}

pub async fn set_login<R: Runner + ?Sized>(
    r: &R,
    name: &str,
    enable: bool,
) -> Result<OpResult, SecurityError> {
    validate_username(name).map_err(SecurityError::Other)?;
    if name == "root" && !enable {
        return Err(SecurityError::Other("不能禁用 root 的登录 shell".into()));
    }
    let shell = if enable { LOGIN_SHELL } else { NOLOGIN };
    run_sudo(
        r,
        &format!("usermod -s {} {}", shell_quote(shell), shell_quote(name)),
        "调整用户登录",
    )
    .await?;
    Ok(OpResult::new(if enable {
        format!("用户 {name} 已允许登录")
    } else {
        format!("用户 {name} 已禁止登录")
    }))
}

pub async fn update_user<R: Runner + ?Sized>(
    r: &R,
    name: &str,
    description: &str,
    group: Option<&str>,
) -> Result<OpResult, SecurityError> {
    validate_username(name).map_err(SecurityError::Other)?;
    let desc = clean_description(description);
    let mut command = format!("usermod -c {}", shell_quote(&desc));
    if let Some(group) = group.filter(|g| !g.is_empty()) {
        validate_group(group).map_err(SecurityError::Other)?;
        command.push_str(&format!(" -g {}", shell_quote(group)));
    }
    command.push_str(&format!(" {}", shell_quote(name)));
    run_sudo(r, &command, "修改用户").await?;
    Ok(OpResult::new(format!("用户 {name} 已更新")))
}

pub async fn delete_user<R: Runner + ?Sized>(
    r: &R,
    name: &str,
    force: bool,
) -> Result<OpResult, SecurityError> {
    validate_username(name).map_err(SecurityError::Other)?;
    if name == "root" {
        return Err(SecurityError::Other("不能删除 root 用户".into()));
    }
    let uid = run_sudo(r, &format!("id -u {}", shell_quote(name)), "读取用户 UID").await?;
    let uid = uid.trim().parse::<u32>().unwrap_or(0);
    if uid < 1000 && !force {
        return Err(SecurityError::Other(
            "系统用户（UID < 1000）默认禁止删除；如确需删除请使用强制删除".into(),
        ));
    }
    run_sudo(r, &format!("userdel -r {}", shell_quote(name)), "删除用户").await?;
    Ok(OpResult::new(format!("用户 {name} 已删除")))
}

pub async fn add_group<R: Runner + ?Sized>(r: &R, name: &str) -> Result<OpResult, SecurityError> {
    validate_group(name).map_err(SecurityError::Other)?;
    run_sudo(r, &format!("groupadd {}", shell_quote(name)), "创建用户组").await?;
    Ok(OpResult::new(format!("用户组 {name} 已创建")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn username_rules() {
        assert!(validate_username("alice").is_ok());
        assert!(validate_username("a_b-c9").is_ok());
        assert!(validate_username("1alice").is_err());
        assert!(validate_username("ab").is_err());
        assert!(validate_username("alice!").is_err());
        assert!(validate_username("root").is_ok());
    }

    #[test]
    fn password_rules() {
        assert!(validate_password("abcdefgh").is_ok());
        assert!(validate_password("1abcdefg").is_err());
        assert!(validate_password("abcdefg").is_err());
        assert!(validate_password("abcd:efgh").is_err());
        assert!(validate_password("abcd\nefgh").is_err());
    }

    #[test]
    fn group_rules() {
        assert!(validate_group("devops").is_ok());
        assert!(validate_group("_svc").is_ok());
        assert!(validate_group("9dev").is_err());
        assert!(validate_group("de v").is_err());
    }

    #[test]
    fn descriptions_are_sanitized() {
        assert_eq!(clean_description("a:b,c\n  d"), "a b c d");
    }

    #[test]
    fn login_shells() {
        assert!(can_login("/bin/bash"));
        assert!(!can_login("/usr/sbin/nologin"));
        assert!(!can_login("/bin/false"));
    }
}
