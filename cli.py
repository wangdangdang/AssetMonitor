# -*- coding: utf-8 -*-
"""命令行入口: 供宝塔计划任务/cron 调用, 不开 Web 界面

用法:
  python cli.py list            # 列出项目
  python cli.py scan 1          # 对项目 id=1 跑一轮扫描
  python cli.py scan 1 2 3      # 多个项目顺序扫描
  python cli.py users           # 列出用户
  python cli.py resetpwd admin 新密码   # 忘记密码时重置(admin 为默认管理员账号)
  python cli.py entry           # 查看安全入口路径
  python cli.py entry reset     # 重置安全入口路径(旧的立即失效)
"""
from __future__ import annotations
import sys

from core import auth, pipeline, store


def main():
    store.init_db()
    args = sys.argv[1:]
    if not args or args[0] == "list":
        for p in store.list_projects():
            last = store.latest_run(p["id"])
            info = f"{last['status']} {last['started_at']}" if last else "未扫描"
            print(f"  [{p['id']}] {p['name']}  (最近: {info})")
        return
    if args[0] == "scan":
        for pid in args[1:]:
            print(f"开始扫描项目 {pid} ...")
            try:
                pipeline.run_scan(int(pid))
                print(f"项目 {pid} 完成")
            except Exception as e:
                print(f"项目 {pid} 失败: {e}")
        return
    if args[0] == "users":
        for u in store.list_users():
            role = "管理员" if u["is_admin"] else "普通用户"
            state = "已停用" if u.get("disabled") else "正常"
            print(f"  {u['username']}  ({role}, {state}, 创建于 {u['created_at']})")
        return
    if args[0] == "resetpwd":
        if len(args) != 3:
            print("用法: python cli.py resetpwd 用户名 新密码")
            return
        username, new_pw = args[1], args[2]
        if not store.get_user(username):
            print(f"用户不存在: {username}")
            return
        store.update_user_password(username, auth.hash_password(new_pw))
        print(f"已重置 {username} 的密码为: {new_pw}  (登录后请尽快修改)")
        return
    if args[0] == "entry":
        if len(args) == 2 and args[1] == "reset":
            p = auth.rotate_entry_path()
            print(f"已重置安全入口: /{p}  (旧的立即失效，重启服务后生效于横幅)")
        else:
            print(f"当前安全入口: /{auth.get_entry_path()}")
        return
    print(__doc__)


if __name__ == "__main__":
    main()
