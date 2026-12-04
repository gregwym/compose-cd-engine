# 手动安装 DSM 宿主服务

本版提供宿主服务和客户端，用一个独立测试项目验证 CM 原生接口。
现有 Deployer 的自动更新、镜像校验与回滚仍走 Compose。
NAS 上的接口格式、名称显示、日志与统计尚未实测，不能据此认为 CM 兼容问题已修复。

## 安装

这些步骤由 NAS 管理者执行。助手没有 NAS SSH 权限，Deployer 也禁止管理自身和执行宿主命令。
通过 File Station 上传同一版本的 `host/` 文件夹，示例暂存位置为 `/volume1/docker/cm-helper-download/host`。
这个目录只用于本次手动安装；开机任务不能从上传目录或项目目录加载代码。
下列路径沿用默认部署目录；若实际不同，统一替换，不能猜测。

1. 在 CM 中新建名为 `cm-helper-test` 的独立项目，目录为 `/volume1/docker/cm-helper-test`。
   使用 [测试 YAML](../synology/cm-host-test.yaml)，并构建、启动。不要选生产业务项目。
2. 在 DSM「控制面板 → 任务计划」新建一次性的用户定义脚本任务，以 `root` 运行以下安装命令。
   这会先检查 Python ≥ 3.8、本机 `synowebapi`、项目列表与测试项目的名称/路径匹配，
   再检查固定安装路径 `/usr/local/libexec/compose-cd-cm-helper/cm_helper.py` 的全部现存上级目录及原文件。
   每一级必须为 root 所有、无符号链接、组和其他用户不可写，且 `synoacltool -get` 明确报告无 DSM ACL。
   有 ACL、工具不可用或输出无法识别时拒绝安装，不自动修改系统目录权限或删除 ACL。
   检查失败时不安装；返回 `cm_project_not_found` 时，先核对 CM 记录，不改用模糊名称匹配。

   ```sh
   sh /volume1/docker/cm-helper-download/host/install.sh \
     /volume1/docker/deployer /volume1/docker \
     cm-helper-test /volume1/docker/cm-helper-test
   ```

3. 新建以 `root` 运行的开机触发任务 `compose-cd-cm-helper`。
   打开 [开机任务脚本](../host/boot-task.sh)，把**全部内容**粘贴到任务的脚本框中。
   将首行命令的 `/usr/bin/python3` 改为安装输出的解释器路径，并按实际部署修改四个项目参数。
   不要只填写 `sh /上传目录/boot-task.sh`，也不要直接执行 `cm_helper.py serve`。
   校验代码必须保存在只有 DSM 管理者可改的任务正文里，不能在开机时从待校验的文件加载。
   保存后运行一次。任务先校验代码路径每一级的权限和 ACL，再让 Python 加载脚本。
   不合格时任务失败，脚本不会执行；返回 `start_requested` 仅表示已发出后台启动请求。
   继续做下一步健康检查。重复启动会被运行锁拒绝，不启动第二个服务。

4. 用同一 `root` 任务入口运行下面的只读检查。应返回 `ok: true`，其中 `result.status` 为 `ready`。
   检查和停止命令直接连接 socket，不加载待检查的宿主脚本。

   ```sh
   /usr/bin/python3 -I - <<'PY'
   import socket
   with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
       connection.settimeout(10)
       connection.connect('/volume1/docker/deployer/run/cm/cm.sock')
       connection.sendall(b'{"op":"health","args":{}}\n')
       print(connection.makefile('rb').readline(65537).decode(), end='')
   PY
   ```

安装新增系统目录中的 `cm_helper.py`（root:root `0700`）、`DEPLOY_ROOT/run/cm/` 中的运行锁及 socket、一个 DSM 开机任务。
安装器只创建缺失的专用代码目录和 `libexec` 父目录，不更改已有系统目录的权限。
代码不位于 File Station 项目树，也不挂入常驻容器；受保护的 DSM 任务先检查代码和全部上级目录的权限与 DSM ACL，再加载代码。
不得把代码改放回 `DEPLOY_ROOT/host`；直接从上传文件执行 `serve` 会被拒绝。
socket 权限为 root:root `0600`。服务不存 DSM 账号、密码或会话，不新增 IP 监听端口。
开机任务在普通重启时重新启动服务；整机重启尚未实测。
DSM 升级可能移除自定义系统文件；升级后先检查服务，缺失时重跑安装，不能改用共享目录自启。
本版不提供 root SPK 安装包，也不更改 DSM 系统服务配置。

## 接入容器并验证

1. 记录当前 Deployer 的镜像、YAML 和启动入口，作为回退点。
   用带有本版 `host` 模块的固定提交镜像；保留原部署的其余设置。
2. 在原 YAML 的 `runner.environment` 增加：

   ```yaml
   CD_CM_HELPER_SOCKET: /run/compose-cm/cm.sock
   ```

3. 在同一 `runner.volumes` 列表增加下面的挂载。目录必须由宿主安装创建，不能让 Docker 代建。
   多文件启动时也可使用 [可选覆盖文件](../synology/compose.cm-host.yaml)；沿用 CM 原有单文件项目时，直接合并这两段。

   ```yaml
   - type: bind
     source: ${DEPLOY_ROOT}/run/cm
     target: /run/compose-cm
     read_only: true
     bind:
       create_host_path: false
   ```

4. 在 CM 构建并启动 Deployer。审批页和 Agent API 在自身重建时短暂中断。
   `runner` 仍为 `network_mode: none`；不把 socket 挂给 gateway 或业务容器。
5. 在 CM 的 runner 容器终端中用命令行客户端读取测试项目。
   `CD_CM_HELPER_SOCKET` 只供这个客户端使用，不会使自动更新改走 CM。

   ```sh
   python3 -m host.cm_helper health
   python3 -m host.cm_helper lookup cm-helper-test /volume1/docker/cm-helper-test
   python3 -m host.cm_helper rebuild cm-helper-test /volume1/docker/cm-helper-test
   ```

6. 在 CM 查看测试项目当前名称、日志中的 `cm-helper-test-sample`、CPU/内存统计及两个容器。
   记录结果。`cm_commands_completed` 只表示收到构建和启动的完成标记，不能代替健康、镜像和 UI 验收。
   宿主脚本不会改写 Compose/.env，但 CM 原生构建会读取项目文件，可能拉镜像或重建整个测试项目。

若接口返回失败、超时或无法识别的格式，不会自动重试或退回裸 Compose。
`cm_completion_unknown`、`cm_timeout_outcome_unknown` 表示需要在 CM 核对实际结果。
杀掉本机调用进程不能保证取消 DSM 已接收的操作；不要直接重提重建。
本版不能直接接管生产的 digest 校验、单服务更新及失败回滚。
接管前还需核对隐式拉取、兄弟服务影响及旧镜像恢复，这些不由本版返回值保证。

## 停止与卸载

1. 先移除 runner 新增的环境变量和 socket 挂载，恢复部署前的 Deployer 镜像/配置，并在 CM 重建。
2. 在 DSM 停用并删除 `compose-cd-cm-helper` 开机任务，再运行以下停止命令。
   `stop` 仅停止这个服务，不停止测试项目或业务容器。

   ```sh
   /usr/bin/python3 -I - <<'PY'
   import socket
   with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
       connection.settimeout(10)
       connection.connect('/volume1/docker/deployer/run/cm/cm.sock')
       connection.sendall(b'{"op":"stop","args":{}}\n')
       print(connection.makefile('rb').readline(65537).decode(), end='')
   PY
   ```

3. 确认 `cm.sock` 已消失后，仅移除本版安装的文件与空目录。
   服务停止失败时先核对进程，不在进程仍运行时删除运行锁。

   ```sh
   rm /volume1/docker/deployer/run/cm/.lock
   rm /usr/local/libexec/compose-cd-cm-helper/cm_helper.py
   rmdir /volume1/docker/deployer/run/cm
   rmdir /usr/local/libexec/compose-cd-cm-helper
   ```

保留共享的 `/usr/local/libexec`；不要递归删除 `DEPLOY_ROOT`、系统目录或项目目录。
一次性安装任务和上传暂存文件可在安装后移除，后续开机不依赖它们。本版没有数据迁移或项目清理。

## 接口与参数

一行请求 `{"op":"lookup","args":{"project":"cm-helper-test","working_dir":"/volume1/docker/cm-helper-test"}}` 返回一行 JSON。
允许 `health`、`lookup`、`rebuild` 和管理用的 `stop`；不接受自由 API、方法、命令或服务子集。
`rebuild` 仅允许服务启动参数指定的测试项目，未指定时完全禁用。
`lookup` 要求 CM 的 `name`/`path` 唯一精确匹配；状态未知时返回 `unknown`，不猜测。

`--deploy-root`、`--projects-root` 必填，路径须存在且规范；部署目录须在项目根目录内。
`--timeout` 是一次重建的总时限，默认 600 秒，上限 1800 秒；查询时限为 30 秒。
请求上限为 64 KiB，单次工具输出上限为 1 MiB，容器关联最多 128 个。
测试范围参数为 `--test-project` 与 `--test-directory`，必须成对指定。
内部工具默认 `/usr/syno/bin/synowebapi`，仅管理员启动参数可改，不由 socket 请求提供。

`SYNO.Docker.Project` 及本机 CLI 没有稳定接口承诺。
参数编码参考[一手宿主调用记录](https://blog.differentpla.net/blog/2025/07/12/synowebapi-container-manager-projects/)，
`build_stream` / `start_stream` 与最终 `Exit Code` 判定参考[公开客户端源码](https://github.com/atom2ueki/mcp-server-synology/blob/278eac33d95defeeda88c0c526160f1caa15be10/src/utils/synology_api.py)。
这些资料不代表 ds923 已验证；不支持的响应会报错，不把 `success: true` 当作完成证据。
无 ACL 的 Linux mode 输出形式参考[直接调用工具的源码](https://github.com/zub2/synoacl/blob/master/synoacl/tool.py)；
本版只接受该明确结果，实际 DSM 输出尚未验证，不能把其他错误当作无 ACL。
