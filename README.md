# FlashProof

A smart contract-based legitimacy scoring system for flash loan users on the Stacks blockchain. FlashProof analyzes usage patterns, detects suspicious behavior, and helps prevent derivative attacks by maintaining reputation scores for all participants.

## Table of Contents

- [Overview](#overview)
- [Features](#features)
- [Technical Specifications](#technical-specifications)
- [Installation](#installation)
- [Usage](#usage)
- [Contract Functions](#contract-functions)
- [Deployment](#deployment)
- [Security Notes](#security-notes)
- [License](#license)

## Overview

FlashProof addresses the growing concern of flash loan attacks in DeFi by implementing a reputation-based scoring system. Each user receives a legitimacy score that increases with successful, legitimate flash loan usage and decreases when suspicious patterns are detected.

The system tracks:
- Individual user legitimacy scores (0-1000 scale)
- Flash loan history and patterns
- Rapid succession detection
- Large loan monitoring
- Known attack pattern matching
- Protocol whitelisting

## Features

### Legitimacy Scoring System
- Initial score of 500 for new users
- Score range: 0 (minimum) to 1000 (maximum)
- Trusted threshold: 750+ points
- Suspicious threshold: below 300 points

### Pattern Detection
- **Rapid Succession Detection**: Identifies loans occurring within 2 blocks of each other
- **Large Loan Monitoring**: Flags transactions exceeding 100,000 STX
- **Derivative Attack Reporting**: Authorized verifiers can report and penalize attack patterns

### Score Adjustments
| Action | Score Change |
|--------|--------------|
| Successful loan completion | +10 |
| Rapid succession penalty | -50 |
| Large amount penalty | -25 |
| Derivative attack penalty | -200 |
| Verification bonus | +100 |

### Administrative Controls
- Contract pause/unpause functionality
- Authorized verifier management
- Protocol whitelisting
- Attack pattern registration

## Technical Specifications

| Attribute | Value |
|-----------|-------|
| Blockchain | Stacks |
| Language | Clarity |
| Version | 1.0.0 |
| Cooldown Period | 6 blocks (~1 hour) |
| Large Loan Threshold | 100,000 STX |
| Rapid Succession Threshold | 2 blocks |

### Data Structures

**User Profile**
```
{
    score: uint,
    total-loans: uint,
    successful-loans: uint,
    last-loan-block: uint,
    registered-at: uint,
    is-verified: bool,
    suspicious-count: uint,
    total-volume: uint
}
```

**Loan History Entry**
```
{
    amount: uint,
    block-height: uint,
    was-successful: bool,
    risk-flags: uint
}
```

### Risk Flags
- `u1`: Large loan flag (amount >= 100,000 STX)
- `u2`: Low score flag (score < 300)
- `u4`: Rapid succession flag

## Installation

### Prerequisites
- [Clarinet](https://github.com/hirosystems/clarinet) (v1.0.0 or higher)
- [Node.js](https://nodejs.org/) (v16 or higher)
- npm or yarn

### Setup

1. Clone the repository:
```bash
git clone https://github.com/your-org/FlashProof.git
cd FlashProof
```

2. Navigate to the contract directory:
```bash
cd FlashProof_contract
```

3. Install dependencies:
```bash
npm install
```

4. Verify the installation:
```bash
clarinet check
```

## Usage

### Running Tests

Execute the test suite using Vitest:
```bash
npm test
```

### Interactive Console

Launch the Clarinet console for interactive testing:
```bash
clarinet console
```

### Example Interactions

**Register a new user:**
```clarity
(contract-call? .FlashProof register-user)
```

**Record a flash loan:**
```clarity
(contract-call? .FlashProof record-flash-loan u1000000 true)
```

**Check user legitimacy score:**
```clarity
(contract-call? .FlashProof get-legitimacy-score tx-sender)
```

**Assess loan risk before execution:**
```clarity
(contract-call? .FlashProof assess-loan-risk tx-sender u50000000)
```

## Contract Functions

### Public Functions

#### User Management

| Function | Parameters | Description |
|----------|------------|-------------|
| `register-user` | none | Register the caller as a new user with initial score of 500 |
| `verify-user` | `user: principal` | Mark a user as verified and apply +100 score bonus (verifiers only) |

#### Flash Loan Operations

| Function | Parameters | Description |
|----------|------------|-------------|
| `record-flash-loan` | `amount: uint, was-successful: bool` | Record a flash loan and update the caller's score based on outcome and risk factors |
| `report-derivative-attack` | `target: principal, pattern-hash: (buff 32)` | Report an attack and apply -200 penalty to target (verifiers only) |

#### Administrative Functions

| Function | Parameters | Description |
|----------|------------|-------------|
| `add-verifier` | `verifier: principal` | Add an authorized verifier (owner only) |
| `remove-verifier` | `verifier: principal` | Remove an authorized verifier (owner only) |
| `register-attack-pattern` | `pattern-hash: (buff 32), description: (string-ascii 100), severity: uint` | Register a known attack pattern (owner only) |
| `whitelist-protocol` | `protocol: principal, name: (string-ascii 50)` | Add a protocol to the whitelist (owner only) |
| `set-contract-paused` | `paused: bool` | Pause or unpause the contract (owner only) |

### Read-Only Functions

#### Score Queries

| Function | Parameters | Returns |
|----------|------------|---------|
| `get-legitimacy-score` | `user: principal` | User's current score or error |
| `get-user-profile` | `user: principal` | Complete user profile data |
| `is-user-trusted` | `user: principal` | `true` if score >= 750 |
| `is-user-suspicious` | `user: principal` | `true` if score < 300 |

#### History and Statistics

| Function | Parameters | Returns |
|----------|------------|---------|
| `get-loan-history` | `user: principal, loan-id: uint` | Specific loan record |
| `get-user-loan-count` | `user: principal` | Total loans by user |
| `get-global-stats` | none | System-wide statistics |
| `get-score-thresholds` | none | Score threshold configuration |

#### Risk Assessment

| Function | Parameters | Returns |
|----------|------------|---------|
| `assess-loan-risk` | `user: principal, amount: uint` | Comprehensive risk assessment including flags and penalties |

#### Administrative Queries

| Function | Parameters | Returns |
|----------|------------|---------|
| `is-owner` | `address: principal` | Check if address is contract owner |
| `is-verifier` | `address: principal` | Check if address is authorized verifier |
| `get-attack-pattern` | `pattern-hash: (buff 32)` | Attack pattern details |
| `is-protocol-whitelisted` | `protocol: principal` | Check protocol whitelist status |

### Error Codes

| Code | Constant | Description |
|------|----------|-------------|
| u100 | `ERR-NOT-AUTHORIZED` | Caller lacks required permissions |
| u101 | `ERR-USER-NOT-FOUND` | User not registered in system |
| u102 | `ERR-INVALID-SCORE` | Invalid score value |
| u103 | `ERR-COOLDOWN-ACTIVE` | User is in cooldown period |
| u104 | `ERR-SUSPICIOUS-ACTIVITY` | Suspicious activity detected |
| u105 | `ERR-ALREADY-REGISTERED` | User already exists |
| u106 | `ERR-INVALID-AMOUNT` | Invalid loan amount (zero) |
| u107 | `ERR-PATTERN-EXISTS` | Attack pattern already registered |
| u108 | `ERR-PATTERN-NOT-FOUND` | Attack pattern not found |

## Deployment

### Local Deployment (Devnet)

1. Start a local Devnet:
```bash
clarinet devnet start
```

2. Deploy the contract:
```bash
clarinet deployments apply -p deployments/default.devnet-plan.yaml
```

### Testnet Deployment

1. Configure your testnet settings in `settings/Testnet.toml`

2. Ensure you have testnet STX for deployment fees

3. Deploy to testnet:
```bash
clarinet deployments apply -p deployments/default.testnet-plan.yaml
```

### Mainnet Deployment

1. Configure mainnet settings in `settings/Mainnet.toml`

2. Review and audit the contract thoroughly

3. Deploy to mainnet:
```bash
clarinet deployments apply -p deployments/default.mainnet-plan.yaml
```

## Security Notes

### Access Control
- The contract implements role-based access control with owner and verifier roles
- Only the contract owner (deployer) can add/remove verifiers, register attack patterns, whitelist protocols, and pause the contract
- Verifiers can verify users and report derivative attacks

### Risk Considerations

1. **Owner Privileges**: The contract owner has significant control. Consider implementing a multi-signature or DAO governance for mainnet deployments.

2. **Score Manipulation**: While the scoring system includes safeguards, coordinated actors could potentially game the system. Monitor for unusual patterns.

3. **Verifier Trust**: Authorized verifiers can significantly impact user scores. Vet verifiers carefully before granting permissions.

4. **Contract Pause**: The pause mechanism is a safety feature but also a centralization risk. Use responsibly.

5. **Flash Loan Integration**: This contract is designed to work alongside flash loan protocols. Ensure proper integration and that flash loan contracts call `record-flash-loan` appropriately.

### Audit Recommendations

Before mainnet deployment:
- Conduct a professional security audit
- Run extensive testnet testing
- Implement monitoring for suspicious scoring patterns
- Consider adding time-locks for administrative functions
- Review and test all edge cases for score calculations

### Best Practices for Integration

1. Call `assess-loan-risk` before approving large flash loans
2. Require user registration before allowing flash loan access
3. Implement additional checks for users with suspicious scores
4. Regularly review and update attack pattern registrations

## Project Structure

```
FlashProof/
├── README.md
├── FlashProof_contract/
│   ├── Clarinet.toml
│   ├── contracts/
│   │   └── FlashProof.clar
│   ├── tests/
│   ├── settings/
│   ├── package.json
│   ├── tsconfig.json
│   └── vitest.config.js
└── .gitignore
```

## License

This project is open source. See the LICENSE file for details.

---

For questions, issues, or contributions, please open an issue on the project repository.
