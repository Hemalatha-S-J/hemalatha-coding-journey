"""Responsive, emoji-free CSS styling for IntraSocial Streamlit UI."""

CUSTOM_CSS = """
<style>
    :root {
        --bg-page: #f6f8fa;
        --bg-card: #ffffff;
        --border-subtle: #d8dee4;
        --text-primary: #1f2328;
        --text-muted: #59636e;
        --accent: #0f4c81;
        --accent-soft: #eaf2f8;
        --success-bg: #edf7ed;
        --success-text: #1e4620;
    }

    .stApp {
        background-color: var(--bg-page);
        color: var(--text-primary);
    }

    .block-container {
        max-width: 920px;
        padding-top: 1.25rem;
        padding-bottom: 3rem;
        padding-left: 1rem;
        padding-right: 1rem;
    }

    /* Hide default Streamlit hamburger & footer noise for a clean app feel */
    #MainMenu {visibility: hidden;}
    footer {visibility: hidden;}

    .is-header {
        background: var(--bg-card);
        border: 1px solid var(--border-subtle);
        border-radius: 10px;
        padding: 0.9rem 1.15rem;
        margin-bottom: 0.9rem;
        display: flex;
        flex-wrap: wrap;
        justify-content: space-between;
        align-items: center;
        gap: 0.5rem;
    }

    .is-brand {
        font-size: 1.2rem;
        font-weight: 700;
        letter-spacing: -0.02em;
        color: var(--accent);
        margin: 0;
    }

    .is-subtitle {
        font-size: 0.82rem;
        color: var(--text-muted);
        margin: 0.1rem 0 0 0;
    }

    .is-card {
        background: var(--bg-card);
        border: 1px solid var(--border-subtle);
        border-radius: 10px;
        padding: 1rem 1.15rem;
        margin-bottom: 0.75rem;
    }

    .is-post-title {
        font-size: 1.04rem;
        font-weight: 600;
        color: var(--text-primary);
        margin: 0.35rem 0 0.45rem 0;
        line-height: 1.35;
    }

    .is-post-meta {
        font-size: 0.8rem;
        color: var(--text-muted);
        display: flex;
        flex-wrap: wrap;
        align-items: center;
        gap: 0.45rem;
    }

    .is-post-body {
        font-size: 0.94rem;
        line-height: 1.55;
        color: var(--text-primary);
        white-space: pre-wrap;
        word-break: break-word;
    }

    .is-badge {
        display: inline-block;
        padding: 0.15rem 0.5rem;
        border-radius: 4px;
        font-size: 0.7rem;
        font-weight: 600;
        text-transform: uppercase;
        letter-spacing: 0.04em;
        background: var(--accent-soft);
        color: var(--accent);
    }

    .is-badge-sec {
        display: inline-block;
        padding: 0.2rem 0.55rem;
        border-radius: 4px;
        font-size: 0.74rem;
        font-weight: 600;
        background: var(--success-bg);
        color: var(--success-text);
        border: 1px solid #c8e6c9;
    }

    .is-msg-mine {
        background: #eaf2f8;
        border: 1px solid #c5dcf0;
        border-radius: 10px;
        padding: 0.65rem 0.9rem;
        margin: 0.4rem 0 0.4rem auto;
        max-width: 82%;
    }

    .is-msg-peer {
        background: #ffffff;
        border: 1px solid var(--border-subtle);
        border-radius: 10px;
        padding: 0.65rem 0.9rem;
        margin: 0.4rem auto 0.4rem 0;
        max-width: 82%;
    }

    .is-msg-meta {
        font-size: 0.72rem;
        color: var(--text-muted);
        margin-top: 0.25rem;
    }

    .is-comment {
        border-left: 2px solid var(--border-subtle);
        padding: 0.35rem 0 0.35rem 0.75rem;
        margin: 0.45rem 0;
        font-size: 0.88rem;
    }

    /* Mobile-friendly touch targets and layout */
    @media (max-width: 768px) {
        .block-container {
            padding-top: 0.75rem;
            padding-left: 0.6rem;
            padding-right: 0.6rem;
        }
        .is-card, .is-header {
            padding: 0.8rem 0.85rem;
        }
        .is-msg-mine, .is-msg-peer {
            max-width: 95%;
        }
        div[data-testid="stButton"] > button {
            min-height: 2.6rem;
            width: 100%;
        }
    }
</style>
"""
