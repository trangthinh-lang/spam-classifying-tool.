"""HTML templates for the Spam Guard embedded UI and OAuth2 callback."""

from service.templates.oauth_callback import render_oauth_callback_html
from service.templates.ui import render_ui_html

__all__ = ["render_oauth_callback_html", "render_ui_html"]
