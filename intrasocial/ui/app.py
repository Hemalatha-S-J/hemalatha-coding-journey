"""Streamlit web application interface for IntraSocial."""

from __future__ import annotations

import html
from typing import Any

import streamlit as st

from intrasocial.async_client import IntraSocialAsyncClient, run_async
from intrasocial.config import API_BASE_URL, get_lan_ip, UI_PORT
from intrasocial.security import (
    decrypt_direct_message,
    decrypt_private_key_vault,
    encrypt_direct_message,
    encrypt_private_key_vault,
    generate_identity_keypair,
    key_fingerprint,
)
from intrasocial.ui.styles import CUSTOM_CSS

st.set_page_config(
    page_title="IntraSocial - Internal LAN Platform",
    layout="centered",
    initial_sidebar_state="collapsed",
)

st.markdown(CUSTOM_CSS, unsafe_allow_html=True)

CLIENT = IntraSocialAsyncClient(base_url=API_BASE_URL, timeout=10.0)


def _init_session_state() -> None:
    defaults: dict[str, Any] = {
        "token": None,
        "user": None,
        "private_key": None,
        "feed_items": [],
        "feed_cursor": None,
        "feed_has_more": False,
        "feed_filter_key": None,
        "open_comments": set(),
    }
    for k, v in defaults.items():
        if k not in st.session_state:
            st.session_state[k] = v


def _clear_session() -> None:
    for key in (
        "token",
        "user",
        "private_key",
        "feed_items",
        "feed_cursor",
        "feed_has_more",
        "feed_filter_key",
    ):
        st.session_state[key] = [] if key == "feed_items" else None
    st.session_state["feed_has_more"] = False
    st.session_state["open_comments"] = set()


def _format_ts(iso_str: str) -> str:
    return iso_str.replace("T", " ").replace("Z", " UTC")


def _render_auth_screen() -> None:
    lan_ip = get_lan_ip()
    st.markdown(
        f"""
        <div class="is-header">
            <div>
                <div class="is-brand">IntraSocial</div>
                <div class="is-subtitle">LAN Internal Collaboration Platform | LAN Address: http://{html.escape(lan_ip)}:{UI_PORT}</div>
            </div>
            <span class="is-badge-sec">E2EE ENABLED</span>
        </div>
        """,
        unsafe_allow_html=True,
    )

    sign_in_tab, register_tab = st.tabs(["Sign In", "Create Account"])

    with sign_in_tab:
        with st.form("login_form", clear_on_submit=False):
            username = st.text_input("Username", placeholder="e.g. alex.morgan")
            password = st.text_input("Password", type="password")
            submitted = st.form_submit_button("Sign In", use_container_width=True)

        if submitted:
            if not username.strip() or not password:
                st.error("Enter both username and password.")
                return
            try:
                res = run_async(
                    CLIENT.request(
                        "POST",
                        "/api/auth/login",
                        json_body={"username": username.strip(), "password": password},
                    )
                )
                priv_bytes = decrypt_private_key_vault(res["key_vault"], password)
                st.session_state["token"] = res["access_token"]
                st.session_state["user"] = res["user"]
                st.session_state["private_key"] = priv_bytes
                st.session_state["feed_filter_key"] = None
                st.rerun()
            except Exception as exc:
                st.error(f"Sign in failed: {exc}")

    with register_tab:
        st.caption(
            "Your X25519 encryption keypair is generated locally and protected by your password. "
            "The first registered account receives Administrator privileges."
        )
        with st.form("register_form", clear_on_submit=False):
            r_username = st.text_input(
                "Username", placeholder="3-32 chars: letters, numbers, '.', '_', '-'"
            )
            r_full_name = st.text_input("Full Name", placeholder="e.g. Alex Morgan")
            r_department = st.text_input("Department", value="Engineering")
            r_bio = st.text_area("Short Bio (optional)", max_chars=250)
            r_password = st.text_input(
                "Password (minimum 8 characters)", type="password"
            )
            r_confirm = st.text_input("Confirm Password", type="password")
            reg_submitted = st.form_submit_button(
                "Create Account", use_container_width=True
            )

        if reg_submitted:
            if r_password != r_confirm:
                st.error("Passwords do not match.")
                return
            if len(r_password) < 8:
                st.error("Password must be at least 8 characters long.")
                return
            try:
                pub_key, priv_bytes = generate_identity_keypair()
                vault = encrypt_private_key_vault(priv_bytes, r_password)
                res = run_async(
                    CLIENT.request(
                        "POST",
                        "/api/auth/register",
                        json_body={
                            "username": r_username.strip(),
                            "full_name": r_full_name.strip(),
                            "department": r_department.strip() or "General",
                            "bio": r_bio.strip(),
                            "password": r_password,
                            "public_key": pub_key,
                            "encrypted_private_key": vault["encrypted_private_key"],
                            "key_salt": vault["key_salt"],
                            "key_nonce": vault["key_nonce"],
                        },
                    )
                )
                st.session_state["token"] = res["access_token"]
                st.session_state["user"] = res["user"]
                st.session_state["private_key"] = priv_bytes
                st.session_state["feed_filter_key"] = None
                st.rerun()
            except Exception as exc:
                st.error(f"Registration failed: {exc}")


def _render_top_bar(user: dict[str, Any], health: dict[str, Any], unread_total: int) -> None:
    lan_ip = health.get("lan_ip") or get_lan_ip()
    name = html.escape(user["full_name"])
    dept = html.escape(user["department"])
    role = html.escape(user["role"].upper())
    unread_label = f" | Unread DMs: {unread_total}" if unread_total > 0 else ""

    col_info, col_btn = st.columns([4, 1])
    with col_info:
        st.markdown(
            f"""
            <div class="is-header">
                <div>
                    <div class="is-brand">IntraSocial</div>
                    <div class="is-subtitle">{name} | {dept} | {role}{unread_label}</div>
                </div>
                <div class="is-subtitle">LAN: http://{html.escape(str(lan_ip))}:{UI_PORT}</div>
            </div>
            """,
            unsafe_allow_html=True,
        )
    with col_btn:
        if st.button("Sign Out", use_container_width=True):
            try:
                run_async(
                    CLIENT.request(
                        "POST", "/api/auth/logout", token=st.session_state["token"]
                    )
                )
            except Exception:
                pass
            _clear_session()
            st.rerun()


def _load_initial_feed(token: str, category: str, search: str) -> None:
    params: dict[str, Any] = {"limit": 8}
    if category != "all":
        params["category"] = category
    if search.strip():
        params["search"] = search.strip()
    feed = run_async(CLIENT.request("GET", "/api/posts/feed", token=token, params=params))
    st.session_state["feed_items"] = feed["items"]
    st.session_state["feed_cursor"] = feed["next_cursor"]
    st.session_state["feed_has_more"] = feed["has_more"]
    st.session_state["feed_filter_key"] = (category, search.strip())


def _render_feed_view(token: str, user: dict[str, Any]) -> None:
    with st.expander("Publish Update", expanded=False):
        with st.form("create_post_form", clear_on_submit=True):
            p_title = st.text_input("Title", placeholder="Short summary of your update")
            p_category = st.selectbox(
                "Category",
                options=["general", "announcement", "engineering", "discussion"],
            )
            p_content = st.text_area(
                "Message", height=110, placeholder="Share details with your LAN team..."
            )
            p_submit = st.form_submit_button("Publish Post", use_container_width=True)

        if p_submit:
            try:
                run_async(
                    CLIENT.request(
                        "POST",
                        "/api/posts",
                        token=token,
                        json_body={
                            "title": p_title,
                            "category": p_category,
                            "content": p_content,
                        },
                    )
                )
                st.session_state["feed_filter_key"] = None
                st.rerun()
            except Exception as exc:
                st.error(f"Could not publish post: {exc}")

    f_col1, f_col2, f_col3 = st.columns([2, 3, 1])
    with f_col1:
        category = st.selectbox(
            "Filter by Category",
            options=["all", "announcement", "engineering", "discussion", "general", "integration"],
            label_visibility="collapsed",
        )
    with f_col2:
        search = st.text_input(
            "Search posts",
            placeholder="Search posts or authors...",
            label_visibility="collapsed",
        )
    with f_col3:
        refresh_clicked = st.button("Refresh", use_container_width=True)

    filter_key = (category, search.strip())
    if refresh_clicked or st.session_state["feed_filter_key"] != filter_key:
        _load_initial_feed(token, category, search)

    posts = st.session_state["feed_items"]
    if not posts:
        st.info("No posts match the current filter. Publish the first update above.")
        return

    for post in posts:
        post_id = int(post["id"])
        author_name = html.escape(post["author_name"])
        author_user = html.escape(post["author_username"])
        dept = html.escape(post["department"])
        cat = html.escape(post["category"])
        title = html.escape(post["title"])
        content = html.escape(post["content"])
        ts = html.escape(_format_ts(post["created_at"]))

        st.markdown(
            f"""
            <div class="is-card">
                <div class="is-post-meta">
                    <span class="is-badge">{cat}</span>
                    <strong>{author_name}</strong> (@{author_user}) &middot; {dept} &middot; {ts}
                </div>
                <div class="is-post-title">{title}</div>
                <div class="is-post-body">{content}</div>
            </div>
            """,
            unsafe_allow_html=True,
        )

        like_label = (
            f"Liked ({post['likes_count']})"
            if post.get("liked_by_me")
            else f"Like ({post['likes_count']})"
        )
        comment_label = f"Comments ({post['comments_count']})"
        can_delete = (
            int(post["author_id"]) == int(user["id"])
            or user["role"] in ("moderator", "admin")
        )

        if can_delete:
            c1, c2, c3 = st.columns([1, 1.3, 1])
        else:
            c1, c2 = st.columns([1, 1.3])
            c3 = None

        with c1:
            if st.button(like_label, key=f"like_{post_id}", use_container_width=True):
                res = run_async(
                    CLIENT.request("POST", f"/api/posts/{post_id}/like", token=token)
                )
                post["liked_by_me"] = res["liked"]
                post["likes_count"] = res["likes_count"]
                st.rerun()

        with c2:
            if st.button(comment_label, key=f"cmt_btn_{post_id}", use_container_width=True):
                opened = st.session_state["open_comments"]
                if post_id in opened:
                    opened.remove(post_id)
                else:
                    opened.add(post_id)
                st.rerun()

        if c3 is not None:
            with c3:
                if st.button("Delete", key=f"del_{post_id}", use_container_width=True):
                    run_async(CLIENT.request("DELETE", f"/api/posts/{post_id}", token=token))
                    st.session_state["feed_filter_key"] = None
                    st.rerun()

        if post_id in st.session_state["open_comments"]:
            comments_data = run_async(
                CLIENT.request("GET", f"/api/posts/{post_id}/comments", token=token)
            )
            for cmt in comments_data["items"]:
                c_author = html.escape(cmt["author_name"])
                c_body = html.escape(cmt["content"])
                c_ts = html.escape(_format_ts(cmt["created_at"]))
                st.markdown(
                    f"""
                    <div class="is-comment">
                        <strong>{c_author}</strong> <span style="color:#59636e;">({c_ts})</span><br/>
                        {c_body}
                    </div>
                    """,
                    unsafe_allow_html=True,
                )

            with st.form(f"comment_form_{post_id}", clear_on_submit=True):
                c_input = st.text_input(
                    "Add a comment",
                    key=f"cmt_input_{post_id}",
                    placeholder="Write a reply...",
                    label_visibility="collapsed",
                )
                c_sub = st.form_submit_button("Post Comment")
            if c_sub and c_input.strip():
                run_async(
                    CLIENT.request(
                        "POST",
                        f"/api/posts/{post_id}/comments",
                        token=token,
                        json_body={"content": c_input.strip()},
                    )
                )
                post["comments_count"] = int(post["comments_count"]) + 1
                st.rerun()

    if st.session_state["feed_has_more"] and st.session_state["feed_cursor"] is not None:
        if st.button("Load More Posts", use_container_width=True):
            params = {
                "limit": 8,
                "cursor_id": st.session_state["feed_cursor"],
            }
            if category != "all":
                params["category"] = category
            if search.strip():
                params["search"] = search.strip()
            more = run_async(
                CLIENT.request("GET", "/api/posts/feed", token=token, params=params)
            )
            st.session_state["feed_items"].extend(more["items"])
            st.session_state["feed_cursor"] = more["next_cursor"]
            st.session_state["feed_has_more"] = more["has_more"]
            st.rerun()


def _render_messages_view(
    token: str, user: dict[str, Any], peers: list[dict[str, Any]]
) -> None:
    priv_key: bytes | None = st.session_state.get("private_key")
    my_fp = key_fingerprint(user["public_key"]) if user.get("public_key") else "N/A"
    st.markdown(
        f"""
        <div class="is-card">
            <span class="is-badge-sec">END-TO-END ENCRYPTED</span>
            <div class="is-subtitle" style="margin-top:0.4rem;">
                Protocol: X25519 ECDH + HKDF-SHA256 + AES-256-GCM |
                Your Identity Fingerprint: <code>{html.escape(my_fp)}</code>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    if priv_key is None:
        st.warning("Your E2EE private key is locked in this session. Sign out and sign back in to unlock messaging.")
        return

    if not peers:
        st.info("No other team members have registered yet. Once colleagues join on the LAN, you can message them here.")
        return

    peer_options = {
        int(p["id"]): (
            f"{p['full_name']} (@{p['username']}, {p['department']})"
            + (f" [{p['unread_count']} unread]" if p["unread_count"] > 0 else "")
        )
        for p in peers
    }
    selected_peer_id = st.selectbox(
        "Select Colleague",
        options=list(peer_options.keys()),
        format_func=lambda pid: peer_options[pid],
    )

    bundle = run_async(CLIENT.fetch_messages_bundle(token, selected_peer_id))
    peer = bundle["peer"]
    thread = bundle["thread"]["items"]
    peer_pub_key = peer["public_key"]

    st.caption(
        f"Peer Key Fingerprint ({peer['full_name']}): {peer.get('fingerprint', 'N/A')}"
    )

    if not thread:
        st.info("No encrypted messages exchanged with this colleague yet.")
    else:
        for item in thread:
            sender_id = int(item["sender_id"])
            recipient_id = int(item["recipient_id"])
            is_mine = sender_id == int(user["id"])
            try:
                plaintext = decrypt_direct_message(
                    ciphertext_b64=item["ciphertext"],
                    nonce_b64=item["nonce"],
                    my_private_key_bytes=priv_key,
                    peer_public_key_b64=peer_pub_key,
                    sender_id=sender_id,
                    recipient_id=recipient_id,
                )
            except Exception:
                plaintext = "[Unable to decrypt message with current key]"

            css_cls = "is-msg-mine" if is_mine else "is-msg-peer"
            who = "You" if is_mine else html.escape(peer["full_name"])
            ts = html.escape(_format_ts(item["created_at"]))
            st.markdown(
                f"""
                <div class="{css_cls}">
                    <div class="is-post-body">{html.escape(plaintext)}</div>
                    <div class="is-msg-meta">{who} &middot; {ts} &middot; AES-256-GCM</div>
                </div>
                """,
                unsafe_allow_html=True,
            )

    with st.form("send_e2ee_form", clear_on_submit=True):
        msg_text = st.text_area(
            "Encrypted Message",
            height=90,
            placeholder="Message is encrypted on your device before transmission...",
        )
        send_col1, send_col2 = st.columns([3, 1])
        with send_col1:
            send_btn = st.form_submit_button("Send Encrypted Message", use_container_width=True)
        with send_col2:
            refresh_btn = st.form_submit_button("Refresh Thread", use_container_width=True)

    if send_btn and msg_text.strip():
        try:
            encrypted_payload = encrypt_direct_message(
                plaintext=msg_text.strip(),
                my_private_key_bytes=priv_key,
                peer_public_key_b64=peer_pub_key,
                sender_id=int(user["id"]),
                recipient_id=int(selected_peer_id),
            )
            run_async(
                CLIENT.request(
                    "POST",
                    "/api/messages/send",
                    token=token,
                    json_body={
                        "recipient_id": int(selected_peer_id),
                        "ciphertext": encrypted_payload["ciphertext"],
                        "nonce": encrypted_payload["nonce"],
                        "sender_public_key": encrypted_payload["sender_public_key"],
                    },
                )
            )
            st.rerun()
        except Exception as exc:
            st.error(f"Failed to encrypt or send message: {exc}")
    elif refresh_btn:
        st.rerun()


def _render_directory_view(users: list[dict[str, Any]]) -> None:
    st.subheader("Organization Directory")
    query = st.text_input("Filter directory", placeholder="Search by name, department, or role...")
    q = query.strip().lower()
    filtered = [
        u
        for u in users
        if not q
        or q in u["full_name"].lower()
        or q in u["username"].lower()
        or q in u["department"].lower()
        or q in u["role"].lower()
    ]
    for member in filtered:
        bio_text = html.escape(member["bio"]) if member.get("bio") else "No bio provided."
        st.markdown(
            f"""
            <div class="is-card">
                <div class="is-post-meta">
                    <span class="is-badge">{html.escape(member['role'])}</span>
                    <strong>{html.escape(member['full_name'])}</strong> (@{html.escape(member['username'])})
                    &middot; {html.escape(member['department'])}
                </div>
                <div class="is-post-body" style="margin-top:0.4rem;">{bio_text}</div>
                <div class="is-msg-meta">Public Key Fingerprint: <code>{html.escape(member.get('fingerprint', ''))}</code></div>
            </div>
            """,
            unsafe_allow_html=True,
        )


def _render_integrations_view(
    token: str, user: dict[str, Any], health: dict[str, Any]
) -> None:
    st.subheader("REST API & LAN Integrations")
    lan_ip = health.get("lan_ip") or get_lan_ip()
    api_port = health.get("api_port", 8000)

    st.markdown(
        f"""
        <div class="is-card">
            <div class="is-post-title">REST API Endpoints</div>
            <div class="is-post-body">
Interactive OpenAPI / Swagger Docs: http://{html.escape(str(lan_ip))}:{api_port}/docs
Health Endpoint: http://{html.escape(str(lan_ip))}:{api_port}/api/health
Active Members: {health.get('users_count', 0)} | Total Posts: {health.get('posts_count', 0)}
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    if user["role"] not in ("admin", "moderator"):
        st.info("Outbound webhook management and inbound integration keys require Moderator or Admin access.")
        return

    if user["role"] == "admin":
        key_res = run_async(
            CLIENT.request("GET", "/api/integrations/bot-key", token=token)
        )
        bot_key = key_res["bot_api_key"]
        with st.expander("Inbound LAN Bot / CI-CD Integration Key", expanded=True):
            st.code(bot_key, language="text")
            sample_cmd = (
                f'Invoke-RestMethod -Method Post -Uri "http://{lan_ip}:{api_port}/api/integrations/inbound" '
                f'-Headers @{{"X-Integration-Key"="{bot_key}"}} '
                '-ContentType "application/json" '
                '-Body \'{"source_name":"CI-Runner","title":"Build Passed","content":"Release v1.2 deployed on LAN.","category":"integration"}\''
            )
            st.code(sample_cmd, language="powershell")
            if st.button("Send Test Inbound Notification"):
                run_async(
                    CLIENT.request(
                        "POST",
                        "/api/integrations/inbound",
                        extra_headers={"X-Integration-Key": bot_key},
                        json_body={
                            "source_name": "LAN Monitor",
                            "title": "Integration Connectivity Verified",
                            "content": "Automated test event received via REST inbound integration.",
                            "category": "integration",
                        },
                    )
                )
                st.session_state["feed_filter_key"] = None
                st.success("Test integration post published to the team feed.")

        with st.expander("Register Outbound Webhook (post.created)", expanded=False):
            with st.form("create_webhook_form", clear_on_submit=True):
                w_name = st.text_input("Integration Name", placeholder="e.g. Build Notifier")
                w_url = st.text_input("Target URL", placeholder="http://192.168.1.50:9000/hook")
                w_secret = st.text_input("Signing Secret (optional, auto-generated if blank)")
                w_submit = st.form_submit_button("Register Webhook")
            if w_submit:
                try:
                    run_async(
                        CLIENT.request(
                            "POST",
                            "/api/integrations/webhooks",
                            token=token,
                            json_body={
                                "name": w_name,
                                "target_url": w_url,
                                "event_type": "post.created",
                                "secret": w_secret or None,
                            },
                        )
                    )
                    st.rerun()
                except Exception as exc:
                    st.error(f"Could not register webhook: {exc}")

    hooks = run_async(CLIENT.request("GET", "/api/integrations/webhooks", token=token))
    st.markdown("#### Active Outbound Webhooks")
    if not hooks["items"]:
        st.caption("No outbound webhooks configured.")
    for h in hooks["items"]:
        col1, col2 = st.columns([4, 1])
        with col1:
            st.markdown(
                f"""
                <div class="is-card">
                    <strong>{html.escape(h['name'])}</strong> ({html.escape(h['event_type'])})<br/>
                    <span class="is-subtitle">{html.escape(h['target_url'])} | Secret: {html.escape(h['secret'])}</span>
                </div>
                """,
                unsafe_allow_html=True,
            )
        with col2:
            if user["role"] == "admin" and st.button("Remove", key=f"rm_hook_{h['id']}"):
                run_async(
                    CLIENT.request("DELETE", f"/api/integrations/webhooks/{h['id']}", token=token)
                )
                st.rerun()


def _render_profile_view(token: str, user: dict[str, Any]) -> None:
    st.subheader("Your Profile & Security Identity")
    st.caption(
        f"Username: @{user['username']} | Role: {user['role'].upper()} | "
        f"Public Key Fingerprint: {user.get('fingerprint', '')}"
    )
    with st.form("profile_update_form"):
        full_name = st.text_input("Full Name", value=user["full_name"])
        department = st.text_input("Department", value=user["department"])
        bio = st.text_area("Bio", value=user.get("bio", ""), max_chars=300)
        submitted = st.form_submit_button("Save Profile")
    if submitted:
        try:
            updated = run_async(
                CLIENT.request(
                    "PATCH",
                    "/api/users/me",
                    token=token,
                    json_body={
                        "full_name": full_name,
                        "department": department,
                        "bio": bio,
                    },
                )
            )
            st.session_state["user"] = updated
            st.success("Profile updated.")
        except Exception as exc:
            st.error(f"Update failed: {exc}")


def _render_admin_view(
    token: str, current_user: dict[str, Any], users: list[dict[str, Any]]
) -> None:
    st.subheader("Administration & Audit Logs")
    st.markdown("#### Member Role Management")
    for member in users:
        mid = int(member["id"])
        col1, col2, col3 = st.columns([3, 2, 1])
        with col1:
            st.write(f"{member['full_name']} (@{member['username']}) - {member['department']}")
        with col2:
            new_role = st.selectbox(
                "Role",
                options=["member", "moderator", "admin"],
                index=["member", "moderator", "admin"].index(member["role"]),
                key=f"role_sel_{mid}",
                label_visibility="collapsed",
                disabled=(mid == int(current_user["id"])),
            )
        with col3:
            if mid != int(current_user["id"]) and st.button("Apply", key=f"role_btn_{mid}"):
                run_async(
                    CLIENT.request(
                        "PATCH",
                        f"/api/admin/users/{mid}/role",
                        token=token,
                        json_body={"role": new_role},
                    )
                )
                st.rerun()

    st.markdown("#### Recent Security Audit Logs")
    logs = run_async(CLIENT.request("GET", "/api/admin/audit-logs", token=token))
    for entry in logs["items"][:25]:
        st.text(
            f"[{_format_ts(entry['created_at'])}] {entry['actor_username']} | "
            f"{entry['action']} | {entry['detail']}"
        )


def main() -> None:
    _init_session_state()

    token: str | None = st.session_state.get("token")
    if not token:
        _render_auth_screen()
        return

    try:
        bundle = run_async(CLIENT.fetch_dashboard_bundle(token, limit=8))
    except Exception as exc:
        st.error(f"Session expired or API unavailable: {exc}")
        _clear_session()
        if st.button("Return to Sign In"):
            st.rerun()
        return

    user = bundle["me"]
    st.session_state["user"] = user
    peers = bundle["peers"]["items"]
    users = bundle["users"]["items"]
    health = bundle["health"]
    unread_total = sum(int(p.get("unread_count", 0)) for p in peers)

    _render_top_bar(user, health, unread_total)

    nav_options = ["Feed", "Messages", "Directory", "Integrations", "Profile"]
    if user["role"] == "admin":
        nav_options.append("Admin")

    selected_nav = st.radio(
        "Navigation",
        options=nav_options,
        horizontal=True,
        label_visibility="collapsed",
    )

    if selected_nav == "Feed":
        _render_feed_view(token, user)
    elif selected_nav == "Messages":
        _render_messages_view(token, user, peers)
    elif selected_nav == "Directory":
        _render_directory_view(users)
    elif selected_nav == "Integrations":
        _render_integrations_view(token, user, health)
    elif selected_nav == "Profile":
        _render_profile_view(token, user)
    elif selected_nav == "Admin":
        _render_admin_view(token, user, users)


if __name__ == "__main__":
    main()
