"""A pretend bank, exposed as an ordinary MCP server.

It knows nothing about Quantersign. Agents should never connect to it
directly, only through the gateway (see gateway.toml).
Money is USD cents.
"""

from mcp.server import MCPServer

bank = MCPServer("demo-bank")
balance_cents = 1_000_000  # $10,000.00


@bank.tool()
def get_balance() -> str:
    """Show the account balance."""
    return f"Balance: ${balance_cents / 100:,.2f} USD"


@bank.tool()
def transfer(amount: int, currency: str, to: str) -> str:
    """Send money. amount is in cents (10000 = $100.00). currency must be USD."""
    global balance_cents
    if currency != "USD":
        raise ValueError("only USD is supported")
    if amount <= 0 or amount > balance_cents:
        raise ValueError("invalid amount")
    balance_cents -= amount
    return f"Sent ${amount / 100:,.2f} USD to {to}. New balance: ${balance_cents / 100:,.2f} USD"


if __name__ == "__main__":
    bank.run()
