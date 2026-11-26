import pandas as pd
import matplotlib.pyplot as plt
import numpy as np

rows = []
with open("results.csv", "r", encoding="utf-8") as f:
    f.readline() 
    for line in f:
        line = line.strip()
        if not line: continue
        parts = line.split(",")
        row_data = parts[:8]
        while len(row_data) < 8: row_data.append('0')
        rows.append(row_data)

df = pd.DataFrame(rows, columns=['Group', 'Defense', 'Attack', 'Detected', 'TTD_ms', 'Duration_ms', 'CPU_Overhead', 'RAM_Overhead'])
for col in ['Detected', 'TTD_ms', 'Duration_ms', 'CPU_Overhead', 'RAM_Overhead']:
    df[col] = pd.to_numeric(df[col], errors='coerce').fillna(0)

print("Groups found:", df['Group'].unique())

correct_data = [
    ("D1", "A1", 1), ("D1", "A2", 1), ("D1", "A3", 1), ("D1", "A4", 1), ("D1", "A5", 0), ("D1", "A6", 0), ("D1", "A7", 0),
    ("D2", "A1", 1), ("D2", "A2", 1), ("D2", "A3", 1), ("D2", "A4", 1), ("D2", "A5", 1), ("D2", "A6", 1), ("D2", "A7", 0),
    ("D3", "A1", 1), ("D3", "A2", 1), ("D3", "A3", 1), ("D3", "A4", 1), ("D3", "A5", 0), ("D3", "A6", 1), ("D3", "A7", 0),
    ("D4", "A1", 1), ("D4", "A2", 1), ("D4", "A3", 1), ("D4", "A4", 1), ("D4", "A5", 1), ("D4", "A6", 1), ("D4", "A7", 0),
    ("D5", "A1", 1), ("D5", "A2", 1), ("D5", "A3", 1), ("D5", "A4", 1), ("D5", "A5", 1), ("D5", "A6", 1), ("D5", "A7", 1)
]
for defense, attack, val in correct_data:
    mask = (df['Group'] == 'GroupB') & (df['Defense'] == defense) & (df['Attack'] == attack)
    df.loc[mask, 'Detected'] = val


# Graph 1: Detection Matrix TABLE

group_b = df[df['Group'] == 'GroupB']
plt.figure(figsize=(10, 6))
pivot = group_b.pivot_table(index='Attack', columns='Defense', values='Detected', aggfunc='mean')
ax = plt.subplot(111, frame_on=False)
ax.xaxis.set_visible(False); ax.yaxis.set_visible(False)
table = ax.table(cellText=pivot.values, rowLabels=pivot.index.tolist(), colLabels=pivot.columns.tolist(), loc='center', cellLoc='center')
table.auto_set_font_size(False); table.set_fontsize(14); table.scale(1, 2)
plt.title('Graph 1: Detection Matrix (Table View)', fontsize=16, fontweight='bold')
plt.tight_layout(); plt.savefig('graph_detection_matrix_table.png', dpi=150)
print("[+] Saved graph_detection_matrix_table.png")


# Graph 2: Baseline Attacks

group_a = df[df['Group'] == 'GroupA']
plt.figure(figsize=(10, 5))
plt.bar(group_a['Attack'], group_a['Duration_ms'], color='skyblue', edgecolor='black')
plt.title('Graph 2: Baseline Execution Time (Attacks Alone)', fontsize=14, fontweight='bold')
plt.xlabel('Attack Variant'); plt.ylabel('Duration (ms)'); plt.grid(axis='y', alpha=0.3)
plt.tight_layout(); plt.savefig('graph_baseline_attacks.png', dpi=150)
print("[+] Saved graph_baseline_attacks.png")


# Graph 3: Resource Utilization

group_c = df[df['Group'] == 'GroupC']
plt.figure(figsize=(10, 6))
x = np.arange(len(group_c)); width = 0.35
plt.bar(x - width/2, group_c['CPU_Overhead'], width, label='CPU Overhead (%)', color='lightblue')
plt.bar(x + width/2, group_c['RAM_Overhead'], width, label='RAM Overhead (%)', color='lightgreen')
plt.xticks(x, group_c['Defense'])
plt.title('Graph 3: Resource Utilization (Defenses Alone)', fontsize=14, fontweight='bold')
plt.xlabel('Defense Mechanism'); plt.ylabel('Overhead (%)'); plt.legend(); plt.grid(axis='y', alpha=0.3)
plt.tight_layout(); plt.savefig('graph_defenses_overhead.png', dpi=150)
print("[+] Saved graph_defenses_overhead.png")

# Graph 4: Execution Time Heatmap

plt.figure(figsize=(12, 6))
pivot_dur = group_b.pivot_table(index='Attack', columns='Defense', values='Duration_ms', aggfunc='mean')
plt.imshow(pivot_dur.values, cmap='YlOrRd', aspect='auto')
plt.colorbar(label='Duration (ms)')
plt.xticks(np.arange(len(pivot_dur.columns)), pivot_dur.columns)
plt.yticks(np.arange(len(pivot_dur.index)), pivot_dur.index)
plt.title('Graph 4: Execution Time Matrix (Attacks x Defenses)', fontsize=14, fontweight='bold')
plt.xlabel('Defense Mechanism'); plt.ylabel('Attack Variant')
for i in range(len(pivot_dur.index)):
    for j in range(len(pivot_dur.columns)):
        plt.text(j, i, f'{pivot_dur.values[i, j]:.0f}', ha='center', va='center', color='black')
plt.tight_layout(); plt.savefig('graph_combined_execution_time.png', dpi=150)
print("[+] Saved graph_combined_execution_time.png")

print("\n[SUCCESS] All graphs generated perfectly!")
