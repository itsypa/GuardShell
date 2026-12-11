use std::fmt;

/// 面向用户的错误类型。消息会直接展示在前端，因此使用中文描述。
#[derive(Debug, Clone)]
pub struct AppError {
    pub message: String,
    pub status: u16,
}

impl AppError {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            status: 400,
        }
    }

    pub fn status(message: impl Into<String>, status: u16) -> Self {
        Self {
            message: message.into(),
            status,
        }
    }

    pub fn unauthorized() -> Self {
        Self::status("访问令牌无效或已过期", 401)
    }

    pub fn forbidden(message: impl Into<String>) -> Self {
        Self::status(message, 403)
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self::status(message, 500)
    }

    pub fn not_found(message: impl Into<String>) -> Self {
        Self::status(message, 404)
    }
}

impl fmt::Display for AppError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for AppError {}

impl From<std::io::Error> for AppError {
    fn from(err: std::io::Error) -> Self {
        AppError::internal(format!("IO 错误: {err}"))
    }
}

impl From<serde_json::Error> for AppError {
    fn from(err: serde_json::Error) -> Self {
        AppError::internal(format!("JSON 错误: {err}"))
    }
}

pub type AppResult<T> = Result<T, AppError>;

/// 便捷宏：`err!("...")` 生成 `AppError::new`。
#[macro_export]
macro_rules! err {
    ($($arg:tt)*) => {
        $crate::error::AppError::new(format!($($arg)*))
    };
}
