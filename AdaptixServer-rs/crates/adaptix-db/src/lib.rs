use adaptix_protocol::{
    AgentData, ChatData, CredsData, DownloadData, PivotData, ScreenData, TargetData, TaskData,
};
use parking_lot::Mutex;
use rusqlite::{params, Connection, OptionalExtension};
use std::path::Path;
use std::sync::Arc;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum DbError {
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("invalid table name: {0}")]
    InvalidTable(String),
}

#[derive(Debug, Clone)]
pub struct ListenerRow {
    pub listener_name: String,
    pub listener_reg_name: String,
    pub listener_config: String,
    pub listener_status: String,
    pub create_time: i64,
    pub watermark: String,
    pub custom_data: Vec<u8>,
}

/// SQLite storage layer 100% schema-compatible with AdaptixServer/core/database/database.go.
#[derive(Clone)]
pub struct Dbms {
    conn: Arc<Mutex<Connection>>,
}

impl Dbms {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, DbError> {
        if let Some(parent) = path.as_ref().parent() {
            if !parent.as_os_str().is_empty() {
                let _ = std::fs::create_dir_all(parent);
            }
        }
        let conn = Connection::open(path)?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA busy_timeout = 10000;
             PRAGMA cache_size = -64000;",
        )?;
        let dbms = Self {
            conn: Arc::new(Mutex::new(conn)),
        };
        dbms.init_schema()?;
        Ok(dbms)
    }

    pub fn open_in_memory() -> Result<Self, DbError> {
        let conn = Connection::open_in_memory()?;
        let dbms = Self {
            conn: Arc::new(Mutex::new(conn)),
        };
        dbms.init_schema()?;
        Ok(dbms)
    }

    fn init_schema(&self) -> Result<(), DbError> {
        let conn = self.conn.lock();
        conn.execute_batch(
            r#"
CREATE TABLE IF NOT EXISTS "Listeners" (
    "ListenerName" TEXT NOT NULL UNIQUE,
    "ListenerRegName" TEXT NOT NULL,
    "ListenerConfig" TEXT NOT NULL,
    "ListenerStatus" TEXT,
    "CreateTime" BIGINT,
    "Watermark" TEXT NOT NULL,
    "CustomData" BLOB
);
CREATE TABLE IF NOT EXISTS "Chat" (
    "Id" INTEGER PRIMARY KEY AUTOINCREMENT,
    "Username" TEXT NOT NULL,
    "Message" TEXT NOT NULL,
    "Date" BIGINT
);
CREATE TABLE IF NOT EXISTS "Downloads" (
    "FileId" TEXT NOT NULL UNIQUE,
    "AgentId" TEXT NOT NULL,
    "AgentName" TEXT NOT NULL,
    "User" TEXT NOT NULL,
    "Computer" TEXT NOT NULL,
    "RemotePath" TEXT NOT NULL,
    "LocalPath" TEXT NOT NULL,
    "TotalSize" BIGINT,
    "RecvSize" BIGINT,
    "Date" BIGINT,
    "State" INTEGER
);
CREATE TABLE IF NOT EXISTS "Screenshots" (
    "ScreenId" TEXT NOT NULL UNIQUE,
    "User" TEXT NOT NULL,
    "Computer" TEXT NOT NULL,
    "LocalPath" TEXT NOT NULL,
    "Note" TEXT,
    "Date" BIGINT
);
CREATE TABLE IF NOT EXISTS "Agents" (
    "Id" TEXT NOT NULL UNIQUE,
    "Crc" TEXT NOT NULL,
    "Name" TEXT NOT NULL,
    "SessionKey" BLOB NOT NULL,
    "Listener" TEXT NOT NULL,
    "Async" INTEGER,
    "ExternalIP" TEXT,
    "InternalIP" TEXT,
    "GmtOffset" INTEGER,
    "Sleep" INTEGER,
    "Jitter" INTEGER,
    "Pid" TEXT,
    "Tid" TEXT,
    "Arch" TEXT,
    "Elevated" INTEGER,
    "Process" TEXT,
    "Os" INTEGER,
    "OsDesc" TEXT,
    "Domain" TEXT,
    "Computer" TEXT,
    "Username" TEXT,
    "Impersonated" TEXT,
    "OemCP" INTEGER,
    "ACP" INTEGER,
    "CreateTime" BIGINT,
    "LastTick" INTEGER,
    "WorkingTime" INTEGER,
    "KillDate" INTEGER,
    "Tags" TEXT,
    "Mark" TEXT,
    "Color" TEXT,
    "TargetId" TEXT,
    "CustomData" BLOB
);
CREATE TABLE IF NOT EXISTS "Tasks" (
    "TaskId" TEXT NOT NULL UNIQUE,
    "AgentId" TEXT NOT NULL,
    "TaskType" INTEGER,
    "Client" TEXT,
    "User" TEXT,
    "Computer" TEXT,
    "StartDate" BIGINT,
    "FinishDate" BIGINT,
    "CommandLine" TEXT NOT NULL,
    "MessageType" INTEGER,
    "Message" TEXT,
    "ClearText" TEXT,
    "Completed" INTEGER
);
CREATE TABLE IF NOT EXISTS "Consoles" (
    "Id" INTEGER PRIMARY KEY AUTOINCREMENT,
    "AgentId" TEXT NOT NULL,
    "Packet" BLOB
);
CREATE TABLE IF NOT EXISTS "Pivots" (
    "Id" INTEGER PRIMARY KEY AUTOINCREMENT,
    "PivotId" TEXT NOT NULL,
    "PivotName" TEXT NOT NULL,
    "ParentAgentId" TEXT NOT NULL,
    "ChildAgentId" TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS "Credentials" (
    "Id" INTEGER PRIMARY KEY AUTOINCREMENT,
    "CredId" TEXT NOT NULL,
    "Username" TEXT,
    "Password" TEXT,
    "Realm" TEXT,
    "Type" TEXT,
    "Tag" TEXT,
    "Date" BIGINT,
    "Storage" TEXT,
    "AgentId" TEXT,
    "Host" TEXT
);
CREATE TABLE IF NOT EXISTS "Targets" (
    "Id" INTEGER PRIMARY KEY AUTOINCREMENT,
    "TargetId" TEXT NOT NULL,
    "Computer" TEXT,
    "Domain" TEXT,
    "Address" TEXT,
    "Os" INTEGER,
    "OsDesk" TEXT,
    "Tag" TEXT,
    "Info" TEXT,
    "Date" BIGINT,
    "Alive" BOOLEAN,
    "Agents" TEXT
);
CREATE TABLE IF NOT EXISTS "ExtenderData" (
    "Id" INTEGER PRIMARY KEY AUTOINCREMENT,
    "ExtenderName" TEXT NOT NULL,
    "Key" TEXT NOT NULL,
    "Value" BLOB,
    UNIQUE("ExtenderName", "Key")
);
CREATE INDEX IF NOT EXISTS idx_tasks_agentid ON Tasks(AgentId);
CREATE INDEX IF NOT EXISTS idx_tasks_startdate ON Tasks(StartDate);
CREATE INDEX IF NOT EXISTS idx_tasks_completed ON Tasks(Completed);
CREATE INDEX IF NOT EXISTS idx_consoles_agentid ON Consoles(AgentId);
CREATE INDEX IF NOT EXISTS idx_downloads_agentid ON Downloads(AgentId);
CREATE INDEX IF NOT EXISTS idx_downloads_date ON Downloads(Date);
CREATE INDEX IF NOT EXISTS idx_screenshots_date ON Screenshots(Date);
CREATE INDEX IF NOT EXISTS idx_credentials_agentid ON Credentials(AgentId);
CREATE INDEX IF NOT EXISTS idx_credentials_credid ON Credentials(CredId);
CREATE INDEX IF NOT EXISTS idx_credentials_dup ON Credentials(Username, Realm, Password);
CREATE INDEX IF NOT EXISTS idx_targets_targetid ON Targets(TargetId);
CREATE INDEX IF NOT EXISTS idx_targets_address ON Targets(Address);
CREATE INDEX IF NOT EXISTS idx_targets_computer_domain ON Targets(Computer, Domain);
CREATE INDEX IF NOT EXISTS idx_pivots_parentagentid ON Pivots(ParentAgentId);
CREATE INDEX IF NOT EXISTS idx_pivots_childagentid ON Pivots(ChildAgentId);
"#,
        )?;
        // Soft migration matching Go database.go
        let _ = conn.execute(r#"ALTER TABLE "Listeners" ADD COLUMN "ListenerStatus" TEXT;"#, []);
        let _ = conn.execute(
            r#"UPDATE "Listeners" SET "ListenerStatus" = 'Listen' WHERE "ListenerStatus" IS NULL;"#,
            [],
        );
        Ok(())
    }

    pub fn table_count(&self, table: &str) -> Result<i64, DbError> {
        let allowed = [
            "Screenshots",
            "Tasks",
            "Consoles",
            "Downloads",
            "Credentials",
            "Targets",
            "Chat",
            "Listeners",
            "Agents",
            "Pivots",
            "ExtenderData",
        ];
        if !allowed.contains(&table) {
            return Err(DbError::InvalidTable(table.to_string()));
        }
        let conn = self.conn.lock();
        let sql = format!(r#"SELECT COUNT(*) FROM "{}""#, table);
        let count: i64 = conn.query_row(&sql, [], |r| r.get(0))?;
        Ok(count)
    }

    // ---- Listeners ----

    pub fn listener_insert(&self, row: &ListenerRow) -> Result<(), DbError> {
        let conn = self.conn.lock();
        conn.execute(
            r#"INSERT OR REPLACE INTO "Listeners"
               (ListenerName, ListenerRegName, ListenerConfig, ListenerStatus, CreateTime, Watermark, CustomData)
               VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)"#,
            params![
                row.listener_name,
                row.listener_reg_name,
                row.listener_config,
                row.listener_status,
                row.create_time,
                row.watermark,
                row.custom_data,
            ],
        )?;
        Ok(())
    }

    pub fn listener_update_status(&self, name: &str, status: &str) -> Result<(), DbError> {
        let conn = self.conn.lock();
        conn.execute(
            r#"UPDATE "Listeners" SET ListenerStatus = ?1 WHERE ListenerName = ?2"#,
            params![status, name],
        )?;
        Ok(())
    }

    pub fn listener_delete(&self, name: &str) -> Result<(), DbError> {
        let conn = self.conn.lock();
        conn.execute(r#"DELETE FROM "Listeners" WHERE ListenerName = ?1"#, params![name])?;
        Ok(())
    }

    pub fn listener_all(&self) -> Result<Vec<ListenerRow>, DbError> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare(
            r#"SELECT ListenerName, ListenerRegName, ListenerConfig, COALESCE(ListenerStatus,'Listen'),
                      COALESCE(CreateTime,0), Watermark, COALESCE(CustomData, X'')
               FROM "Listeners""#,
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(ListenerRow {
                listener_name: r.get(0)?,
                listener_reg_name: r.get(1)?,
                listener_config: r.get(2)?,
                listener_status: r.get(3)?,
                create_time: r.get(4)?,
                watermark: r.get(5)?,
                custom_data: r.get(6)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(DbError::from)
    }

    // ---- Agents ----

    pub fn agent_upsert(&self, a: &AgentData) -> Result<(), DbError> {
        let conn = self.conn.lock();
        conn.execute(
            r#"INSERT OR REPLACE INTO "Agents"
               (Id, Crc, Name, SessionKey, Listener, Async, ExternalIP, InternalIP, GmtOffset,
                Sleep, Jitter, Pid, Tid, Arch, Elevated, Process, Os, OsDesc, Domain, Computer,
                Username, Impersonated, OemCP, ACP, CreateTime, LastTick, WorkingTime, KillDate,
                Tags, Mark, Color, TargetId, CustomData)
               VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,
                       ?21,?22,?23,?24,?25,?26,?27,?28,?29,?30,?31,?32,?33)"#,
            params![
                a.id,
                a.crc,
                a.name,
                a.session_key,
                a.listener,
                a.is_async as i32,
                a.external_ip,
                a.internal_ip,
                a.gmt_offset,
                a.sleep,
                a.jitter,
                a.pid,
                a.tid,
                a.arch,
                a.elevated as i32,
                a.process,
                a.os,
                a.os_desc,
                a.domain,
                a.computer,
                a.username,
                a.impersonated,
                a.oem_cp,
                a.acp,
                a.create_time,
                a.last_tick,
                a.working_time,
                a.kill_date,
                a.tags,
                a.mark,
                a.color,
                a.target_id,
                a.custom_data,
            ],
        )?;
        Ok(())
    }

    pub fn agent_update_tick(&self, agent_id: &str, last_tick: i64) -> Result<(), DbError> {
        let conn = self.conn.lock();
        conn.execute(
            r#"UPDATE "Agents" SET LastTick = ?1 WHERE Id = ?2"#,
            params![last_tick, agent_id],
        )?;
        Ok(())
    }

    pub fn agent_delete(&self, agent_id: &str) -> Result<(), DbError> {
        let conn = self.conn.lock();
        conn.execute(r#"DELETE FROM "Agents" WHERE Id = ?1"#, params![agent_id])?;
        Ok(())
    }

    pub fn agent_all(&self) -> Result<Vec<AgentData>, DbError> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare(
            r#"SELECT Id, Crc, Name, SessionKey, Listener, COALESCE(Async,0),
                      COALESCE(ExternalIP,''), COALESCE(InternalIP,''), COALESCE(GmtOffset,0),
                      COALESCE(Sleep,0), COALESCE(Jitter,0), COALESCE(Pid,''), COALESCE(Tid,''),
                      COALESCE(Arch,''), COALESCE(Elevated,0), COALESCE(Process,''),
                      COALESCE(Os,0), COALESCE(OsDesc,''), COALESCE(Domain,''), COALESCE(Computer,''),
                      COALESCE(Username,''), COALESCE(Impersonated,''), COALESCE(OemCP,0),
                      COALESCE(ACP,0), COALESCE(CreateTime,0), COALESCE(LastTick,0),
                      COALESCE(WorkingTime,0), COALESCE(KillDate,0), COALESCE(Tags,''),
                      COALESCE(Mark,''), COALESCE(Color,''), COALESCE(TargetId,''),
                      COALESCE(CustomData, X'')
               FROM "Agents""#,
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(AgentData {
                id: r.get(0)?,
                crc: r.get(1)?,
                name: r.get(2)?,
                session_key: r.get(3)?,
                listener: r.get(4)?,
                is_async: r.get::<_, i32>(5)? != 0,
                external_ip: r.get(6)?,
                internal_ip: r.get(7)?,
                gmt_offset: r.get(8)?,
                sleep: r.get::<_, i64>(9)?.max(0) as u32,
                jitter: r.get::<_, i64>(10)?.max(0) as u32,
                pid: r.get(11)?,
                tid: r.get(12)?,
                arch: r.get(13)?,
                elevated: r.get::<_, i32>(14)? != 0,
                process: r.get(15)?,
                os: r.get(16)?,
                os_desc: r.get(17)?,
                domain: r.get(18)?,
                computer: r.get(19)?,
                username: r.get(20)?,
                impersonated: r.get(21)?,
                oem_cp: r.get(22)?,
                acp: r.get(23)?,
                create_time: r.get(24)?,
                last_tick: r.get(25)?,
                working_time: r.get(26)?,
                kill_date: r.get(27)?,
                tags: r.get(28)?,
                mark: r.get(29)?,
                color: r.get(30)?,
                target_id: r.get(31)?,
                custom_data: r.get(32)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(DbError::from)
    }

    // ---- Tasks ----

    pub fn task_insert(&self, t: &TaskData) -> Result<(), DbError> {
        let conn = self.conn.lock();
        conn.execute(
            r#"INSERT OR IGNORE INTO "Tasks"
               (TaskId, AgentId, TaskType, Client, User, Computer, StartDate, FinishDate,
                CommandLine, MessageType, Message, ClearText, Completed)
               VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)"#,
            params![
                t.task_id,
                t.agent_id,
                t.task_type,
                t.client,
                t.user,
                t.computer,
                t.start_date,
                t.finish_date,
                t.command_line,
                t.message_type,
                t.message,
                t.clear_text,
                t.completed as i32,
            ],
        )?;
        Ok(())
    }

    pub fn task_update(&self, t: &TaskData) -> Result<(), DbError> {
        let conn = self.conn.lock();
        conn.execute(
            r#"UPDATE "Tasks"
               SET FinishDate = ?1, MessageType = ?2, Message = ?3, ClearText = ?4, Completed = ?5
               WHERE TaskId = ?6"#,
            params![
                t.finish_date,
                t.message_type,
                t.message,
                t.clear_text,
                t.completed as i32,
                t.task_id,
            ],
        )?;
        Ok(())
    }

    pub fn task_delete(&self, task_id: &str) -> Result<(), DbError> {
        let conn = self.conn.lock();
        conn.execute(r#"DELETE FROM "Tasks" WHERE TaskId = ?1"#, params![task_id])?;
        Ok(())
    }

    pub fn task_all_for_agent(&self, agent_id: &str, limit: i64, offset: i64) -> Result<Vec<TaskData>, DbError> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare(
            r#"SELECT TaskId, AgentId, COALESCE(TaskType,0), COALESCE(Client,''),
                      COALESCE(User,''), COALESCE(Computer,''), COALESCE(StartDate,0),
                      COALESCE(FinishDate,0), CommandLine, COALESCE(MessageType,0),
                      COALESCE(Message,''), COALESCE(ClearText,''), COALESCE(Completed,0)
               FROM "Tasks" WHERE AgentId = ?1 ORDER BY StartDate DESC LIMIT ?2 OFFSET ?3"#,
        )?;
        let rows = stmt.query_map(params![agent_id, limit, offset], |r| {
            Ok(TaskData {
                task_id: r.get(0)?,
                agent_id: r.get(1)?,
                task_type: r.get(2)?,
                client: r.get(3)?,
                user: r.get(4)?,
                computer: r.get(5)?,
                start_date: r.get(6)?,
                finish_date: r.get(7)?,
                command_line: r.get(8)?,
                message_type: r.get(9)?,
                message: r.get(10)?,
                clear_text: r.get(11)?,
                completed: r.get::<_, i32>(12)? != 0,
                ..Default::default()
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(DbError::from)
    }

    pub fn task_get(&self, task_id: &str) -> Result<Option<TaskData>, DbError> {
        let conn = self.conn.lock();
        conn.query_row(
            r#"SELECT TaskId, AgentId, COALESCE(TaskType,0), COALESCE(Client,''),
                      COALESCE(User,''), COALESCE(Computer,''), COALESCE(StartDate,0),
                      COALESCE(FinishDate,0), CommandLine, COALESCE(MessageType,0),
                      COALESCE(Message,''), COALESCE(ClearText,''), COALESCE(Completed,0)
               FROM "Tasks" WHERE TaskId = ?1"#,
            params![task_id],
            |r| {
                Ok(TaskData {
                    task_id: r.get(0)?,
                    agent_id: r.get(1)?,
                    task_type: r.get(2)?,
                    client: r.get(3)?,
                    user: r.get(4)?,
                    computer: r.get(5)?,
                    start_date: r.get(6)?,
                    finish_date: r.get(7)?,
                    command_line: r.get(8)?,
                    message_type: r.get(9)?,
                    message: r.get(10)?,
                    clear_text: r.get(11)?,
                    completed: r.get::<_, i32>(12)? != 0,
                    ..Default::default()
                })
            },
        )
        .optional()
        .map_err(DbError::from)
    }

    pub fn task_completed_for_agent(
        &self,
        agent_id: &str,
        limit: i64,
        offset: i64,
    ) -> Result<Vec<TaskData>, DbError> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare(
            r#"SELECT TaskId, AgentId, COALESCE(TaskType,0), COALESCE(Client,''),
                      COALESCE(User,''), COALESCE(Computer,''), COALESCE(StartDate,0),
                      COALESCE(FinishDate,0), CommandLine, COALESCE(MessageType,0),
                      COALESCE(Message,''), COALESCE(ClearText,''), COALESCE(Completed,0)
               FROM "Tasks" WHERE AgentId = ?1 AND Completed = 1 ORDER BY StartDate DESC LIMIT ?2 OFFSET ?3"#,
        )?;
        let rows = stmt.query_map(params![agent_id, limit, offset], |r| {
            Ok(TaskData {
                task_id: r.get(0)?,
                agent_id: r.get(1)?,
                task_type: r.get(2)?,
                client: r.get(3)?,
                user: r.get(4)?,
                computer: r.get(5)?,
                start_date: r.get(6)?,
                finish_date: r.get(7)?,
                command_line: r.get(8)?,
                message_type: r.get(9)?,
                message: r.get(10)?,
                clear_text: r.get(11)?,
                completed: r.get::<_, i32>(12)? != 0,
                ..Default::default()
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(DbError::from)
    }

    // ---- Consoles ----

    pub fn console_insert(&self, agent_id: &str, packet: &[u8]) -> Result<(), DbError> {
        let conn = self.conn.lock();
        conn.execute(
            r#"INSERT INTO "Consoles" (AgentId, Packet) VALUES (?1, ?2)"#,
            params![agent_id, packet],
        )?;
        Ok(())
    }

    pub fn console_all_for_agent(&self, agent_id: &str, limit: i64) -> Result<Vec<Vec<u8>>, DbError> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare(
            r#"SELECT Packet FROM (
                 SELECT Id, Packet FROM "Consoles" WHERE AgentId = ?1 ORDER BY Id DESC LIMIT ?2
               ) ORDER BY Id ASC"#,
        )?;
        let rows = stmt.query_map(params![agent_id, limit], |r| r.get::<_, Vec<u8>>(0))?;
        rows.collect::<Result<Vec<_>, _>>().map_err(DbError::from)
    }

    pub fn console_delete_for_agent(&self, agent_id: &str) -> Result<(), DbError> {
        let conn = self.conn.lock();
        conn.execute(r#"DELETE FROM "Consoles" WHERE AgentId = ?1"#, params![agent_id])?;
        Ok(())
    }

    // ---- Chat ----

    pub fn chat_insert(&self, chat: &ChatData) -> Result<(), DbError> {
        let conn = self.conn.lock();
        conn.execute(
            r#"INSERT INTO "Chat" (Username, Message, Date) VALUES (?1, ?2, ?3)"#,
            params![chat.username, chat.message, chat.date],
        )?;
        Ok(())
    }

    pub fn chat_all(&self) -> Result<Vec<ChatData>, DbError> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare(r#"SELECT Username, Message, COALESCE(Date,0) FROM "Chat" ORDER BY Id ASC"#)?;
        let rows = stmt.query_map([], |r| {
            Ok(ChatData {
                username: r.get(0)?,
                message: r.get(1)?,
                date: r.get(2)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(DbError::from)
    }

    // ---- Downloads ----

    pub fn download_upsert(&self, d: &DownloadData) -> Result<(), DbError> {
        let conn = self.conn.lock();
        conn.execute(
            r#"INSERT OR REPLACE INTO "Downloads"
               (FileId, AgentId, AgentName, User, Computer, RemotePath, LocalPath, TotalSize, RecvSize, Date, State)
               VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)"#,
            params![
                d.file_id,
                d.agent_id,
                d.agent_name,
                d.user,
                d.computer,
                d.remote_path,
                d.local_path,
                d.total_size,
                d.recv_size,
                d.date,
                d.state,
            ],
        )?;
        Ok(())
    }

    pub fn download_all(&self) -> Result<Vec<DownloadData>, DbError> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare(
            r#"SELECT FileId, AgentId, AgentName, User, Computer, RemotePath, LocalPath,
                      COALESCE(TotalSize,0), COALESCE(RecvSize,0), COALESCE(Date,0), COALESCE(State,0)
               FROM "Downloads" ORDER BY Date DESC"#,
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(DownloadData {
                file_id: r.get(0)?,
                agent_id: r.get(1)?,
                agent_name: r.get(2)?,
                user: r.get(3)?,
                computer: r.get(4)?,
                remote_path: r.get(5)?,
                local_path: r.get(6)?,
                total_size: r.get(7)?,
                recv_size: r.get(8)?,
                date: r.get(9)?,
                state: r.get(10)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(DbError::from)
    }

    pub fn download_get(&self, file_id: &str) -> Result<Option<DownloadData>, DbError> {
        let conn = self.conn.lock();
        conn.query_row(
            r#"SELECT FileId, AgentId, AgentName, User, Computer, RemotePath, LocalPath,
                      COALESCE(TotalSize,0), COALESCE(RecvSize,0), COALESCE(Date,0), COALESCE(State,0)
               FROM "Downloads" WHERE FileId = ?1"#,
            params![file_id],
            |r| {
                Ok(DownloadData {
                    file_id: r.get(0)?,
                    agent_id: r.get(1)?,
                    agent_name: r.get(2)?,
                    user: r.get(3)?,
                    computer: r.get(4)?,
                    remote_path: r.get(5)?,
                    local_path: r.get(6)?,
                    total_size: r.get(7)?,
                    recv_size: r.get(8)?,
                    date: r.get(9)?,
                    state: r.get(10)?,
                })
            },
        )
        .optional()
        .map_err(DbError::from)
    }

    pub fn download_delete(&self, file_id: &str) -> Result<(), DbError> {
        let conn = self.conn.lock();
        conn.execute(r#"DELETE FROM "Downloads" WHERE FileId = ?1"#, params![file_id])?;
        Ok(())
    }

    // ---- Screenshots ----

    pub fn screenshot_insert(&self, s: &ScreenData) -> Result<(), DbError> {
        let conn = self.conn.lock();
        conn.execute(
            r#"INSERT OR REPLACE INTO "Screenshots" (ScreenId, User, Computer, LocalPath, Note, Date)
               VALUES (?1,?2,?3,?4,?5,?6)"#,
            params![s.screen_id, s.user, s.computer, s.local_path, s.note, s.date],
        )?;
        Ok(())
    }

    pub fn screenshot_all(&self) -> Result<Vec<ScreenData>, DbError> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare(
            r#"SELECT ScreenId, User, Computer, LocalPath, COALESCE(Note,''), COALESCE(Date,0)
               FROM "Screenshots" ORDER BY Date DESC"#,
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(ScreenData {
                screen_id: r.get(0)?,
                user: r.get(1)?,
                computer: r.get(2)?,
                local_path: r.get(3)?,
                note: r.get(4)?,
                date: r.get(5)?,
                content: Vec::new(),
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(DbError::from)
    }

    pub fn screenshot_get(&self, screen_id: &str) -> Result<Option<ScreenData>, DbError> {
        let conn = self.conn.lock();
        conn.query_row(
            r#"SELECT ScreenId, User, Computer, LocalPath, COALESCE(Note,''), COALESCE(Date,0)
               FROM "Screenshots" WHERE ScreenId = ?1"#,
            params![screen_id],
            |r| {
                Ok(ScreenData {
                    screen_id: r.get(0)?,
                    user: r.get(1)?,
                    computer: r.get(2)?,
                    local_path: r.get(3)?,
                    note: r.get(4)?,
                    date: r.get(5)?,
                    content: Vec::new(),
                })
            },
        )
        .optional()
        .map_err(DbError::from)
    }

    pub fn screenshot_update_note(&self, screen_id: &str, note: &str) -> Result<(), DbError> {
        let conn = self.conn.lock();
        conn.execute(
            r#"UPDATE "Screenshots" SET Note = ?1 WHERE ScreenId = ?2"#,
            params![note, screen_id],
        )?;
        Ok(())
    }

    pub fn screenshot_delete(&self, screen_id: &str) -> Result<(), DbError> {
        let conn = self.conn.lock();
        conn.execute(r#"DELETE FROM "Screenshots" WHERE ScreenId = ?1"#, params![screen_id])?;
        Ok(())
    }

    // ---- Pivots ----

    pub fn pivot_insert(&self, p: &PivotData) -> Result<(), DbError> {
        let conn = self.conn.lock();
        conn.execute(
            r#"INSERT INTO "Pivots" (PivotId, PivotName, ParentAgentId, ChildAgentId) VALUES (?1,?2,?3,?4)"#,
            params![p.pivot_id, p.pivot_name, p.parent_agent_id, p.child_agent_id],
        )?;
        Ok(())
    }

    pub fn pivot_delete(&self, pivot_id: &str) -> Result<(), DbError> {
        let conn = self.conn.lock();
        conn.execute(r#"DELETE FROM "Pivots" WHERE PivotId = ?1"#, params![pivot_id])?;
        Ok(())
    }

    pub fn pivot_all(&self) -> Result<Vec<PivotData>, DbError> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare(
            r#"SELECT PivotId, PivotName, ParentAgentId, ChildAgentId FROM "Pivots""#,
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(PivotData {
                pivot_id: r.get(0)?,
                pivot_name: r.get(1)?,
                parent_agent_id: r.get(2)?,
                child_agent_id: r.get(3)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(DbError::from)
    }

    // ---- Credentials ----

    pub fn cred_insert(&self, c: &CredsData) -> Result<(), DbError> {
        let conn = self.conn.lock();
        conn.execute(
            r#"INSERT OR REPLACE INTO "Credentials"
               (CredId, Username, Password, Realm, Type, Tag, Date, Storage, AgentId, Host)
               VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)"#,
            params![
                c.cred_id,
                c.username,
                c.password,
                c.realm,
                c.cred_type,
                c.tag,
                c.date,
                c.storage,
                c.agent_id,
                c.host,
            ],
        )?;
        Ok(())
    }

    pub fn cred_update(&self, c: &CredsData) -> Result<(), DbError> {
        let conn = self.conn.lock();
        conn.execute(
            r#"UPDATE "Credentials"
               SET Username = ?1, Password = ?2, Realm = ?3, Type = ?4, Tag = ?5, Storage = ?6, Host = ?7
               WHERE CredId = ?8"#,
            params![
                c.username,
                c.password,
                c.realm,
                c.cred_type,
                c.tag,
                c.storage,
                c.host,
                c.cred_id,
            ],
        )?;
        Ok(())
    }

    pub fn cred_set_tag(&self, cred_id: &str, tag: &str) -> Result<(), DbError> {
        let conn = self.conn.lock();
        conn.execute(
            r#"UPDATE "Credentials" SET Tag = ?1 WHERE CredId = ?2"#,
            params![tag, cred_id],
        )?;
        Ok(())
    }

    pub fn cred_all(&self) -> Result<Vec<CredsData>, DbError> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare(
            r#"SELECT CredId, COALESCE(Username,''), COALESCE(Password,''), COALESCE(Realm,''),
                      COALESCE(Type,''), COALESCE(Tag,''), COALESCE(Date,0),
                      COALESCE(Storage,''), COALESCE(AgentId,''), COALESCE(Host,'')
               FROM "Credentials""#,
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(CredsData {
                cred_id: r.get(0)?,
                username: r.get(1)?,
                password: r.get(2)?,
                realm: r.get(3)?,
                cred_type: r.get(4)?,
                tag: r.get(5)?,
                date: r.get(6)?,
                storage: r.get(7)?,
                agent_id: r.get(8)?,
                host: r.get(9)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(DbError::from)
    }

    pub fn cred_delete(&self, cred_id: &str) -> Result<(), DbError> {
        let conn = self.conn.lock();
        conn.execute(r#"DELETE FROM "Credentials" WHERE CredId = ?1"#, params![cred_id])?;
        Ok(())
    }

    // ---- Targets ----

    pub fn target_insert(&self, t: &TargetData) -> Result<(), DbError> {
        let conn = self.conn.lock();
        let agents_json = serde_json::to_string(&t.agents).unwrap_or_else(|_| "[]".into());
        conn.execute(
            r#"INSERT OR REPLACE INTO "Targets"
               (TargetId, Computer, Domain, Address, Os, OsDesk, Tag, Info, Date, Alive, Agents)
               VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)"#,
            params![
                t.target_id,
                t.computer,
                t.domain,
                t.address,
                t.os,
                t.os_desk,
                t.tag,
                t.info,
                t.date,
                t.alive,
                agents_json,
            ],
        )?;
        Ok(())
    }

    pub fn target_update(&self, t: &TargetData) -> Result<(), DbError> {
        let conn = self.conn.lock();
        conn.execute(
            r#"UPDATE "Targets"
               SET Computer = ?1, Domain = ?2, Address = ?3, Os = ?4, OsDesk = ?5, Tag = ?6, Info = ?7, Alive = ?8
               WHERE TargetId = ?9"#,
            params![
                t.computer,
                t.domain,
                t.address,
                t.os,
                t.os_desk,
                t.tag,
                t.info,
                t.alive,
                t.target_id,
            ],
        )?;
        Ok(())
    }

    pub fn target_set_tag(&self, target_id: &str, tag: &str) -> Result<(), DbError> {
        let conn = self.conn.lock();
        conn.execute(
            r#"UPDATE "Targets" SET Tag = ?1 WHERE TargetId = ?2"#,
            params![tag, target_id],
        )?;
        Ok(())
    }

    pub fn target_all(&self) -> Result<Vec<TargetData>, DbError> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare(
            r#"SELECT TargetId, COALESCE(Computer,''), COALESCE(Domain,''), COALESCE(Address,''),
                      COALESCE(Os,0), COALESCE(OsDesk,''), COALESCE(Tag,''), COALESCE(Info,''),
                      COALESCE(Date,0), COALESCE(Alive,0), COALESCE(Agents,'[]')
               FROM "Targets""#,
        )?;
        let rows = stmt.query_map([], |r| {
            let agents_str: String = r.get(10)?;
            let agents: Vec<String> = serde_json::from_str(&agents_str).unwrap_or_default();
            Ok(TargetData {
                target_id: r.get(0)?,
                computer: r.get(1)?,
                domain: r.get(2)?,
                address: r.get(3)?,
                os: r.get(4)?,
                os_desk: r.get(5)?,
                tag: r.get(6)?,
                info: r.get(7)?,
                date: r.get(8)?,
                alive: r.get(9)?,
                agents,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(DbError::from)
    }

    pub fn target_delete(&self, target_id: &str) -> Result<(), DbError> {
        let conn = self.conn.lock();
        conn.execute(r#"DELETE FROM "Targets" WHERE TargetId = ?1"#, params![target_id])?;
        Ok(())
    }

    // ---- ExtenderData KV ----

    pub fn extender_data_save(
        &self,
        extender_name: &str,
        key: &str,
        value: &[u8],
    ) -> Result<(), DbError> {
        let conn = self.conn.lock();
        conn.execute(
            r#"INSERT INTO "ExtenderData" (ExtenderName, Key, Value) VALUES (?1, ?2, ?3)
               ON CONFLICT(ExtenderName, Key) DO UPDATE SET Value = excluded.Value"#,
            params![extender_name, key, value],
        )?;
        Ok(())
    }

    pub fn extender_data_load(
        &self,
        extender_name: &str,
        key: &str,
    ) -> Result<Option<Vec<u8>>, DbError> {
        let conn = self.conn.lock();
        let val = conn
            .query_row(
                r#"SELECT Value FROM "ExtenderData" WHERE ExtenderName = ?1 AND Key = ?2"#,
                params![extender_name, key],
                |r| r.get::<_, Vec<u8>>(0),
            )
            .optional()?;
        Ok(val)
    }

    pub fn extender_data_delete(&self, extender_name: &str, key: &str) -> Result<(), DbError> {
        let conn = self.conn.lock();
        conn.execute(
            r#"DELETE FROM "ExtenderData" WHERE ExtenderName = ?1 AND Key = ?2"#,
            params![extender_name, key],
        )?;
        Ok(())
    }

    pub fn extender_data_keys(&self, extender_name: &str) -> Result<Vec<String>, DbError> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare(
            r#"SELECT Key FROM "ExtenderData" WHERE ExtenderName = ?1 ORDER BY Key ASC"#,
        )?;
        let rows = stmt.query_map(params![extender_name], |r| r.get::<_, String>(0))?;
        rows.collect::<Result<Vec<_>, _>>().map_err(DbError::from)
    }

    pub fn extender_data_delete_all(&self, extender_name: &str) -> Result<(), DbError> {
        let conn = self.conn.lock();
        conn.execute(
            r#"DELETE FROM "ExtenderData" WHERE ExtenderName = ?1"#,
            params![extender_name],
        )?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schema_and_crud_roundtrip() {
        let db = Dbms::open_in_memory().unwrap();
        let agent = AgentData {
            id: "deadbeef".into(),
            crc: "11223344".into(),
            name: "beacon".into(),
            session_key: vec![1, 2, 3, 4],
            listener: "http_1".into(),
            computer: "DC01".into(),
            ..Default::default()
        };
        db.agent_upsert(&agent).unwrap();
        assert_eq!(db.table_count("Agents").unwrap(), 1);
        let all = db.agent_all().unwrap();
        assert_eq!(all[0].id, "deadbeef");
        assert_eq!(all[0].session_key, vec![1, 2, 3, 4]);

        db.extender_data_save("topology", "layout", b"{\"nodes\":[]}").unwrap();
        assert_eq!(
            db.extender_data_load("topology", "layout").unwrap().unwrap(),
            b"{\"nodes\":[]}"
        );
        assert_eq!(db.extender_data_keys("topology").unwrap(), vec!["layout"]);
    }
}
