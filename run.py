#!/usr/bin/env python3
"""
QUIC_Auditor Master Control Script

Orchestrates all components: auditor, attacker simulator, ML training, and inference.
Provides interactive menu to run different modes.
"""
import argparse
import sys
import subprocess
import os
import time
from pathlib import Path


class QuicAuditorControl:
    def __init__(self):
        self.project_dir = Path(__file__).parent
        self.ml_outputs_dir = self.project_dir / "ml_outputs"
        self.csv_file = self.project_dir / "quic_research_data.csv"
        self.model_file = self.ml_outputs_dir / "isolation_forest.pkl"

    def check_dependencies(self):
        """Verify required packages are installed."""
        required = ["scapy", "pandas", "sklearn", "matplotlib", "numpy"]
        missing = []
        for pkg in required:
            try:
                __import__(pkg)
            except ImportError:
                missing.append(pkg)
        
        if missing:
            print(f"[!] Missing packages: {', '.join(missing)}")
            print(f"    Run: pip install -r requirements.txt")
            return False
        return True

    def run_auditor(self):
        """Start the network monitoring auditor."""
        print("\n[*] Starting QUIC Auditor...")
        print("    Listening on UDP port 443 for QUIC traffic.")
        print("    Events logged to: quic_research_data.csv")
        print("    Press Ctrl+C to stop.\n")
        try:
            subprocess.run([sys.executable, "auditor.py"], cwd=self.project_dir)
        except KeyboardInterrupt:
            print("\n[*] Auditor stopped.")

    def run_attacker(self):
        """Launch the attack simulator."""
        print("\n[*] Starting Attack Simulator...")
        print("    This will forge spoofed QUIC packets.")
        try:
            subprocess.run([sys.executable, "attacker.py"], cwd=self.project_dir)
        except KeyboardInterrupt:
            print("\n[*] Attack simulator stopped.")

    def run_dos_simulator(self):
        """Launch the DoS simulator."""
        print("\n[*] Starting DoS Simulator...")
        print("    This will flood with random CIDs.")
        try:
            subprocess.run([sys.executable, "dos_simulator.py"], cwd=self.project_dir)
        except KeyboardInterrupt:
            print("\n[*] DoS simulator stopped.")

    def run_trainer(self, n_estimators=200, contamination=0.01, seed=42):
        """Train the ML model."""
        if not self.csv_file.exists():
            print(f"[!] CSV file not found: {self.csv_file}")
            print("    Run auditor.py first to collect data.")
            return False

        print(f"\n[*] Training ML model from {self.csv_file}...")
        cmd = [
            sys.executable,
            "ml_trainer.py",
            str(self.csv_file),
            "--output-dir", str(self.ml_outputs_dir),
            "--n-estimators", str(n_estimators),
            "--contamination", str(contamination),
            "--seed", str(seed)
        ]
        try:
            result = subprocess.run(cmd, cwd=self.project_dir, capture_output=False)
            return result.returncode == 0
        except Exception as e:
            print(f"[!] Training failed: {e}")
            return False

    def run_inference(self):
        """Run real-time anomaly scoring."""
        if not self.model_file.exists():
            print(f"[!] Model not found: {self.model_file}")
            print("    Run training mode first.")
            return

        print(f"\n[*] Running inference with model: {self.model_file}")
        try:
            subprocess.run([sys.executable, "ml_inference.py", "--model", str(self.model_file)], cwd=self.project_dir)
        except KeyboardInterrupt:
            print("\n[*] Inference stopped.")

    def show_status(self):
        """Display system status."""
        print("\n" + "="*60)
        print("QUIC_Auditor Project Status")
        print("="*60)
        
        print(f"\n[*] Dependencies: {'✓ OK' if self.check_dependencies() else '✗ Missing'}")
        print(f"[*] CSV Dataset: {'✓ Exists' if self.csv_file.exists() else '✗ Not created'}")
        if self.csv_file.exists():
            row_count = sum(1 for _ in open(self.csv_file)) - 1  # Subtract header
            print(f"    └─ Rows: {row_count}")
        
        print(f"[*] ML Model: {'✓ Trained' if self.model_file.exists() else '✗ Not trained'}")
        if self.model_file.exists():
            size_mb = self.model_file.stat().st_size / (1024 * 1024)
            print(f"    └─ Size: {size_mb:.2f} MB")
        
        print(f"[*] Plots: {len(list(self.ml_outputs_dir.glob('*.png')))} PNG files")
        print("\n" + "="*60 + "\n")

    def interactive_menu(self):
        """Show interactive menu."""
        while True:
            print("\n" + "="*60)
            print("QUIC_Auditor Control Panel")
            print("="*60)
            print("\n1. [COLLECT]  Start Auditor (monitor traffic)")
            print("2. [ATTACK]   Simulate Attack (requires running auditor)")
            print("3. [DOS]      Simulate DoS Attack")
            print("4. [TRAIN]    Train ML Model (from CSV data)")
            print("5. [INFER]    Real-time Anomaly Scoring")
            print("6. [STATUS]   Show System Status")
            print("0. [EXIT]     Quit")
            print("="*60)
            
            choice = input("\nSelect option (0-6): ").strip()
            
            if choice == "0":
                print("[*] Exiting.")
                break
            elif choice == "1":
                self.run_auditor()
            elif choice == "2":
                self.run_attacker()
            elif choice == "3":
                self.run_dos_simulator()
            elif choice == "4":
                n_est = input("Number of estimators [200]: ").strip() or "200"
                cont = input("Contamination rate [0.01]: ").strip() or "0.01"
                self.run_trainer(int(n_est), float(cont))
            elif choice == "5":
                self.run_inference()
            elif choice == "6":
                self.show_status()
            else:
                print("[!] Invalid choice.")


def main():
    parser = argparse.ArgumentParser(
        description="QUIC_Auditor Master Control",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python run.py                    # Interactive menu
  python run.py --auditor          # Run auditor only
  python run.py --train            # Train model
  python run.py --infer            # Run inference
  python run.py --status           # Show status
        """
    )
    parser.add_argument("--auditor", action="store_true", help="Start auditor")
    parser.add_argument("--attacker", action="store_true", help="Start attacker")
    parser.add_argument("--dos", action="store_true", help="Start DoS simulator")
    parser.add_argument("--train", action="store_true", help="Train ML model")
    parser.add_argument("--infer", action="store_true", help="Run inference")
    parser.add_argument("--status", action="store_true", help="Show status")
    parser.add_argument("--n-estimators", type=int, default=200, help="ML model hyperparameter")
    parser.add_argument("--contamination", type=float, default=0.01, help="ML contamination rate")
    
    args = parser.parse_args()
    controller = QuicAuditorControl()
    
    # If specific mode requested
    if args.status:
        controller.show_status()
    elif args.auditor:
        if not controller.check_dependencies():
            sys.exit(1)
        controller.run_auditor()
    elif args.attacker:
        if not controller.check_dependencies():
            sys.exit(1)
        controller.run_attacker()
    elif args.dos:
        if not controller.check_dependencies():
            sys.exit(1)
        controller.run_dos_simulator()
    elif args.train:
        if not controller.check_dependencies():
            sys.exit(1)
        if not controller.run_trainer(args.n_estimators, args.contamination):
            sys.exit(1)
    elif args.infer:
        if not controller.check_dependencies():
            sys.exit(1)
        controller.run_inference()
    else:
        # Interactive menu
        if not controller.check_dependencies():
            print("[!] Please install dependencies: pip install -r requirements.txt")
            sys.exit(1)
        controller.interactive_menu()


if __name__ == "__main__":
    main()
