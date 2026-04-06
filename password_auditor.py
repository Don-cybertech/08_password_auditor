"""
password_auditor.py — Full Password Audit Suite
================================================
Portfolio Project #8 | Don Achema (@Don-cybertech)

Commands:
  audit    – Analyse password strength + check for breaches
  generate – Generate a strong random password or passphrase
  bulk     – Audit multiple passwords from a text file

Examples:
  python password_auditor.py audit
  python password_auditor.py audit -p "MyP@ssw0rd!" --no-breach
  python password_auditor.py generate --length 20
  python password_auditor.py generate --passphrase --words 5
  python password_auditor.py bulk -f passwords.txt
"""

import argparse
import getpass
import sys
from pathlib import Path

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.rule import Rule
from rich.text import Text
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich import box

import strength_checker as sc
import breach_checker   as bc
import password_generator as pg


console = Console()

BANNER = """[bold cyan]
 ██████╗  █████╗ ███████╗███████╗██╗    ██╗ ██████╗ ██████╗ ██████╗
 ██╔══██╗██╔══██╗██╔════╝██╔════╝██║    ██║██╔═══██╗██╔══██╗██╔══██╗
 ██████╔╝███████║███████╗███████╗██║ █╗ ██║██║   ██║██████╔╝██║  ██║
 ██╔═══╝ ██╔══██║╚════██║╚════██║██║███╗██║██║   ██║██╔══██╗██║  ██║
 ██║     ██║  ██║███████║███████║╚███╔███╔╝╚██████╔╝██║  ██║██████╔╝
 ╚═╝     ╚═╝  ╚═╝╚══════╝╚══════╝ ╚══╝╚══╝  ╚═════╝ ╚═╝  ╚═╝╚═════╝
[/bold cyan][dim] █████╗ ██╗   ██╗██████╗ ██╗████████╗ ██████╗ ██████╗
██╔══██╗██║   ██║██╔══██╗██║╚══██╔══╝██╔═══██╗██╔══██╗
███████║██║   ██║██║  ██║██║   ██║   ██║   ██║██████╔╝
██╔══██║██║   ██║██║  ██║██║   ██║   ██║   ██║██╔══██╗
██║  ██║╚██████╔╝██████╔╝██║   ██║   ╚██████╔╝██║  ██║
╚═╝  ╚═╝ ╚═════╝ ╚═════╝ ╚═╝   ╚═╝    ╚═════╝ ╚═╝  ╚═╝[/dim]
[dim]Full Password Audit Suite  |  Portfolio Project #8[/dim]"""


# ── Helpers ────────────────────────────────────────────────────────────────────

def _score_bar(score: int, color: str, width: int = 30) -> str:
    filled = int(score / 100 * width)
    bar    = "█" * filled + "░" * (width - filled)
    return f"[{color}]{bar}[/{color}]"


def _grade_style(grade: str) -> str:
    return {
        "EXCELLENT": "bold green",
        "STRONG":    "bold bright_green",
        "FAIR":      "bold yellow",
        "WEAK":      "bold dark_orange",
        "CRITICAL":  "bold red",
    }.get(grade, "white")


def print_banner():
    console.print(BANNER)


# ── Audit command ──────────────────────────────────────────────────────────────

def cmd_audit(args):
    console.print(Rule("[bold cyan]PASSWORD AUDIT[/bold cyan]"))

    # Get password
    if args.password:
        password = args.password
        console.print("[dim]Auditing provided password...[/dim]\n")
    else:
        password = getpass.getpass("  Enter password to audit (hidden): ")
        console.print()

    if not password:
        console.print("[red]✗[/red] No password provided.")
        sys.exit(1)

    # ── Strength analysis ──────────────────────────────────────────────────────
    result = sc.analyse(password)
    score  = result["score"]
    grade  = result["grade"]
    color  = result["grade_color"]

    # Score panel
    score_text = Text()
    score_text.append(f"\n  Score:  ", style="dim")
    score_text.append(f"{score}/100  ", style=f"bold")
    score_text.append(_score_bar(score, color))
    score_text.append(f"\n  Grade:  ", style="dim")
    score_text.append(f"  {grade}  ", style=f"bold on {color} black")
    score_text.append(f"\n  Length: {result['length']} chars   ", style="dim")
    score_text.append(f"Entropy: {result['entropy']} bits   ", style="dim")
    score_text.append(f"Charset: {result['charset_size']} symbols\n", style="dim")

    console.print(Panel(
        score_text,
        title="[bold]Strength Analysis[/bold]",
        border_style=color,
        padding=(0, 2),
    ))

    # Breakdown table
    table = Table(box=box.SIMPLE, show_header=True, header_style="bold dim")
    table.add_column("Category",  style="dim",   min_width=16)
    table.add_column("Points",    justify="right", min_width=8)
    table.add_column("Detail",    style="dim")

    for item in result["breakdown"]:
        pts   = item["points"]
        label = item["label"]
        style = "green" if pts > 0 else ("red" if pts < 0 else "dim")
        pts_str = f"[{style}]{'+' if pts > 0 else ''}{pts}[/{style}]"
        table.add_row(label, pts_str, item["detail"])

    console.print(table)

    # Warnings
    if result["warnings"]:
        console.print("\n[bold yellow]⚠  Warnings:[/bold yellow]")
        for w in result["warnings"]:
            console.print(f"  [yellow]•[/yellow] {w}")

    # Suggestions
    console.print("\n[bold cyan]💡 Suggestions:[/bold cyan]")
    for s in result["suggestions"]:
        console.print(f"  [cyan]→[/cyan] {s}")

    # ── Breach check ──────────────────────────────────────────────────────────
    if not args.no_breach:
        console.print()
        with Progress(
            SpinnerColumn(),
            TextColumn("[cyan]Checking HaveIBeenPwned database...[/cyan]"),
            console=console,
            transient=True,
        ) as p:
            p.add_task("check", total=None)
            breach = bc.check_breach(password)

        console.print(Rule("[bold cyan]BREACH CHECK[/bold cyan]"))

        if breach["error"]:
            console.print(f"[yellow]⚠[/yellow]  Could not reach HIBP API: {breach['error']}")
            console.print("[dim]   (Breach check requires internet access)[/dim]")
        elif breach["pwned"]:
            console.print(Panel(
                f"[bold red]⛔  PASSWORD FOUND IN {breach['count']:,} DATA BREACHES[/bold red]\n\n"
                f"[red]This password has been exposed in known data breaches.\n"
                f"You should change it immediately on any site where it is used.[/red]",
                border_style="red",
                padding=(1, 2),
            ))
        else:
            console.print(Panel(
                "[bold green]✓  Password not found in any known breach[/bold green]\n\n"
                "[dim]Checked against the HaveIBeenPwned database using k-anonymity.\n"
                "Your password was never sent over the network.[/dim]",
                border_style="green",
                padding=(1, 2),
            ))
    else:
        console.print("\n[dim](Breach check skipped — use without --no-breach to enable)[/dim]")


# ── Generate command ───────────────────────────────────────────────────────────

def cmd_generate(args):
    console.print(Rule("[bold cyan]PASSWORD GENERATOR[/bold cyan]"))

    generated = []

    if args.passphrase:
        for i in range(args.count):
            pwd = pg.generate_passphrase(
                word_count=args.words,
                separator=args.separator,
                capitalise=not args.no_caps,
                add_number=not args.no_number,
            )
            generated.append(pwd)
    elif args.pin:
        for i in range(args.count):
            generated.append(pg.generate_pin(args.pin_length))
    else:
        for i in range(args.count):
            pwd = pg.generate_random(
                length=args.length,
                use_upper=not args.no_upper,
                use_digits=not args.no_digits,
                use_symbols=not args.no_symbols,
            )
            generated.append(pwd)

    table = Table(box=box.ROUNDED, show_header=True, border_style="cyan")
    table.add_column("#",        style="dim",       width=4)
    table.add_column("Password", style="bold green", min_width=30)
    table.add_column("Score",    justify="center",  width=8)
    table.add_column("Grade",    justify="center",  width=12)

    for i, pwd in enumerate(generated, 1):
        result = sc.analyse(pwd)
        grade_style = _grade_style(result["grade"])
        table.add_row(
            str(i),
            pwd,
            str(result["score"]),
            f"[{grade_style}]{result['grade']}[/{grade_style}]",
        )

    console.print(table)
    console.print(f"\n[dim]Generated {len(generated)} password(s). "
                  f"Copy and store in a password manager.[/dim]")


# ── Bulk command ───────────────────────────────────────────────────────────────

def cmd_bulk(args):
    console.print(Rule("[bold cyan]BULK AUDIT[/bold cyan]"))

    path = Path(args.file)
    if not path.exists():
        console.print(f"[red]✗[/red] File not found: {path}")
        sys.exit(1)

    passwords = [line.strip() for line in path.read_text().splitlines() if line.strip()]
    if not passwords:
        console.print("[red]✗[/red] No passwords found in file.")
        sys.exit(1)

    console.print(f"[dim]Auditing {len(passwords)} passwords from [cyan]{path}[/cyan]...[/dim]\n")

    table = Table(box=box.ROUNDED, show_header=True, border_style="cyan")
    table.add_column("#",        style="dim",   width=5)
    table.add_column("Password", min_width=20)
    table.add_column("Score",    justify="center", width=7)
    table.add_column("Grade",    justify="center", width=12)
    table.add_column("Warnings", style="dim")

    grades = {"EXCELLENT": 0, "STRONG": 0, "FAIR": 0, "WEAK": 0, "CRITICAL": 0}

    for i, pwd in enumerate(passwords, 1):
        result  = sc.analyse(pwd)
        grade   = result["grade"]
        color   = result["grade_color"]
        grades[grade] += 1
        warn    = result["warnings"][0] if result["warnings"] else "—"
        display = pwd if len(pwd) <= 24 else pwd[:21] + "..."
        table.add_row(
            str(i),
            f"[cyan]{display}[/cyan]",
            f"[bold]{result['score']}[/bold]",
            f"[bold {color}]{grade}[/bold {color}]",
            warn,
        )

    console.print(table)

    # Summary
    console.print(Rule("[dim]Summary[/dim]"))
    summary = Table(box=box.SIMPLE, show_header=False)
    summary.add_column("Grade", style="bold", min_width=12)
    summary.add_column("Count", justify="right")
    for grade, count in grades.items():
        if count:
            style = _grade_style(grade)
            summary.add_row(f"[{style}]{grade}[/{style}]", str(count))
    console.print(summary)

    weak = grades["CRITICAL"] + grades["WEAK"]
    if weak:
        console.print(f"\n[red]⚠  {weak} password(s) are WEAK or CRITICAL — replace immediately.[/red]")
    else:
        console.print("\n[green]✓  All passwords meet minimum strength requirements.[/green]")


# ── CLI setup ──────────────────────────────────────────────────────────────────

def build_parser():
    parser = argparse.ArgumentParser(
        prog="password_auditor",
        description="Full Password Audit Suite — strength, breach detection, and generation.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # audit
    aud = sub.add_parser("audit", help="Audit a single password")
    aud.add_argument("-p", "--password",  help="Password to audit (omit to enter securely)")
    aud.add_argument("--no-breach",       action="store_true", help="Skip HaveIBeenPwned check")

    # generate
    gen = sub.add_parser("generate", help="Generate a strong password")
    gen.add_argument("--length",      type=int, default=16, help="Password length (default: 16)")
    gen.add_argument("--count",       type=int, default=5,  help="How many to generate (default: 5)")
    gen.add_argument("--no-upper",    action="store_true",  help="Exclude uppercase letters")
    gen.add_argument("--no-digits",   action="store_true",  help="Exclude digits")
    gen.add_argument("--no-symbols",  action="store_true",  help="Exclude symbols")
    gen.add_argument("--passphrase",  action="store_true",  help="Generate a passphrase instead")
    gen.add_argument("--words",       type=int, default=4,  help="Words in passphrase (default: 4)")
    gen.add_argument("--separator",   default="-",          help="Passphrase separator (default: -)")
    gen.add_argument("--no-caps",     action="store_true",  help="Don't capitalise passphrase words")
    gen.add_argument("--no-number",   action="store_true",  help="Don't append number to passphrase")
    gen.add_argument("--pin",         action="store_true",  help="Generate a numeric PIN")
    gen.add_argument("--pin-length",  type=int, default=6,  help="PIN length (default: 6)")

    # bulk
    blk = sub.add_parser("bulk", help="Audit multiple passwords from a file")
    blk.add_argument("-f", "--file", required=True, help="Path to text file (one password per line)")

    return parser


# ── Entry point ────────────────────────────────────────────────────────────────

def main():
    print_banner()
    parser = build_parser()
    args   = parser.parse_args()

    try:
        if args.command == "audit":    cmd_audit(args)
        elif args.command == "generate": cmd_generate(args)
        elif args.command == "bulk":     cmd_bulk(args)
    except KeyboardInterrupt:
        console.print("\n[yellow]Interrupted.[/yellow]")
        sys.exit(0)


if __name__ == "__main__":
    main()
