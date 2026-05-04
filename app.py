# app.py — Аналіз firewall logs для виявлення атак сканування портів
# Автор: Гончарук О. П., гр. ННІ4-24-202 Кб
# Дисципліна: Алгоритмізація та програмування, 2026
import streamlit as st
import pandas as pd
import numpy as np
import matplotlib.pyplot as plt
import seaborn as sns
from collections import Counter
import io
# ============================================================
# 1. ЗАВАНТАЖЕННЯ ТА ВАЛІДАЦІЯ ДАНИХ
# ============================================================
REQUIRED_COLUMNS = ['timestamp', 'ip_src', 'ip_dst',
                    'port_src', 'port_dst', 'protocol',
                    'action', 'flags']
def load_data(uploaded_file):
    """Зчитує CSV-журнал МЕ, конвертує типи, валідує структуру."""
    try:
        df = pd.read_csv(uploaded_file, parse_dates=['timestamp'])
        missing = [c for c in REQUIRED_COLUMNS if c not in df.columns]
        if missing:
            st.error(f'Відсутні обов\'язкові колонки: {missing}')
            return None
        df.dropna(subset=['timestamp', 'ip_src'], inplace=True)
        df['port_dst'] = pd.to_numeric(df['port_dst'],
                                       errors='coerce').fillna(0).astype(int)
        df.sort_values('timestamp', inplace=True)
        df.reset_index(drop=True, inplace=True)
        return df
    except Exception as e:
        st.error(f'Помилка читання файлу: {e}')
        return None
# ============================================================
# 2. ВИЯВЛЕННЯ СКАНУВАННЯ ПОРТІВ
# ============================================================
def classify_scan_type(group_df):
    """Визначає переважний тип сканування для групи записів."""
    proto = group_df['protocol'].mode()[0] if not group_df.empty else 'TCP'
    flags_series = group_df['flags'].fillna('').str.upper()
    if proto == 'ICMP':
        return 'ICMP sweep'
    if proto == 'UDP':
        return 'UDP scan'
    # TCP-based scans
    has_fin = flags_series.str.contains('FIN').any()
    has_psh = flags_series.str.contains('PSH').any()
    has_urg = flags_series.str.contains('URG').any()
    has_ack = flags_series.str.contains('ACK').any()
    empty_flags = (flags_series == '').sum() / max(len(flags_series), 1)
    if has_fin and has_psh and has_urg:
        return 'XMAS scan'
    if empty_flags > 0.5:
        return 'NULL scan'
    if has_fin and not has_ack:
        return 'FIN scan'
    return 'SYN scan'
def detect_port_scanning(df, window_sec=60, threshold=15,
                         deny_rate_min=0.7):
    """Виявляє IP-адреси, що здійснюють сканування портів."""
    threats = []
    df_indexed = df.set_index('timestamp')
    for ip, group in df_indexed.groupby('ip_src'):
        try:
            # Підрахунок унікальних портів у вікні
            ports_in_window = (
                group['port_dst']
                .rolling(f'{window_sec}s')
                .apply(lambda x: x.nunique(), raw=False)
            )
            max_unique = ports_in_window.max()
            deny_rate = (group['action'].str.upper() == 'DENY').mean()
            if max_unique >= threshold and deny_rate >= deny_rate_min:
                scan_type = classify_scan_type(group)
                duration = (group.index[-1] - group.index[0]).total_seconds()
                intensity = len(group) / max(duration / 60, 1)
                threats.append({
                    'ip_src': ip,
                    'scan_type': scan_type,
                    'unique_ports': int(group['port_dst'].nunique()),
                    'connections': len(group),
                    'deny_count': int((group['action'].str.upper()=='DENY').sum()),
                    'deny_rate': round(deny_rate * 100, 1),
                    'first_seen': str(group.index.min()),
                    'last_seen': str(group.index.max()),
                    'intensity': round(intensity, 1),
                })
        except Exception as e:
            st.warning(f'Помилка аналізу {ip}: {e}')
    return pd.DataFrame(threats)
# ============================================================
# 3. ВІЗУАЛІЗАЦІЯ
# ============================================================
def plot_timeline(df, threat_ips):
    """Часова діаграма активності підозрілих IP-адрес."""
    fig, ax = plt.subplots(figsize=(12, 4))
    mask = df['ip_src'].isin(threat_ips)
    suspicious = df[mask].copy()
    suspicious['minute'] = suspicious['timestamp'].dt.floor('T')
    grouped = suspicious.groupby(['minute', 'ip_src']).size().reset_index(name='count')
    for ip in threat_ips:
        sub = grouped[grouped['ip_src'] == ip]
        ax.plot(sub['minute'], sub['count'], label=ip, linewidth=1.5)
    ax.set_xlabel('Час')
    ax.set_ylabel('Кількість спроб за хвилину')
    ax.set_title('Часова діаграма активності підозрілих IP-адрес')
    ax.legend(fontsize=8)
    plt.tight_layout()
    return fig
def plot_port_distribution(df, threat_ips):
    """Гістограма розподілу сканованих портів."""
    fig, ax = plt.subplots(figsize=(12, 4))
    mask = df['ip_src'].isin(threat_ips)
    ports = df[mask]['port_dst']
    bins = list(range(0, 1025, 50)) + [65535]
    ax.hist(ports, bins=bins, color='steelblue', edgecolor='white')
    ax.set_xlabel('Номер порту призначення')
    ax.set_ylabel('Кількість звернень')
    ax.set_title('Розподіл сканованих портів')
    plt.tight_layout()
    return fig
def plot_scan_types(threats_df):
    """Кругова діаграма типів виявлених атак."""
    if threats_df.empty:
        return None
    fig, ax = plt.subplots(figsize=(6, 6))
    counts = threats_df['scan_type'].value_counts()
    ax.pie(counts, labels=counts.index, autopct='%1.1f%%', startangle=90)
    ax.set_title('Розподіл типів атак сканування')
    return fig
# ============================================================
# 4. ГОЛОВНА ФУНКЦІЯ — ІНТЕРФЕЙС STREAMLIT
# ============================================================
def main():
    st.set_page_config(page_title='Firewall Log Analyzer',
                       page_icon=':shield:', layout='wide')
    st.title(':shield: Аналіз журналів МЕ: виявлення сканування портів')
    st.markdown('Завантажте CSV-файл журналу міжмережевого екрану '
                'для виявлення атак сканування портів.')
    # --- Бокова панель ---
    with st.sidebar:
        st.header('Параметри аналізу')
        uploaded = st.file_uploader('Оберіть CSV-файл журналу', type=['csv'])
        window = st.slider('Часове вікно (сек)', 10, 300, 60, step=10)
        threshold = st.slider('Мін. унікальних портів', 5, 200, 15, step=5)
        deny_min = st.slider('Мін. частка DENY (%)', 50, 100, 70) / 100
    if uploaded is None:
        st.info('Завантажте файл журналу для початку аналізу.')
        return
    # --- Завантаження ---
    with st.spinner('Завантаження даних...'):
        df = load_data(uploaded)
    if df is None:
        return
    st.success(f'Завантажено {len(df):,} записів журналу.')
    # --- Аналіз ---
    with st.spinner('Виявлення загроз...'):
        threats = detect_port_scanning(df, window, threshold, deny_min)
    # --- Метрики ---
    col1, col2, col3 = st.columns(3)
    col1.metric('Усього записів', f'{len(df):,}')
    col2.metric('Унікальних IP-джерел', df['ip_src'].nunique())
    col3.metric('Виявлено атак', len(threats))
    # --- Таблиця загроз ---
    st.subheader('Виявлені атаки сканування')
    if threats.empty:
        st.info('Атак не виявлено при поточних параметрах.')
    else:
        st.dataframe(threats, use_container_width=True)
        csv_out = threats.to_csv(index=False).encode('utf-8')
        st.download_button('Експортувати звіт CSV', csv_out,
                           'threats_report.csv', 'text/csv')
    # --- Візуалізація ---
    if not threats.empty:
        threat_ips = threats['ip_src'].tolist()
        st.subheader('Часова діаграма активності')
        st.pyplot(plot_timeline(df, threat_ips))
        st.subheader('Розподіл сканованих портів')
        st.pyplot(plot_port_distribution(df, threat_ips))
        col_a, col_b = st.columns([1, 1])
        with col_a:
            st.subheader('Типи атак')
            fig_pie = plot_scan_types(threats)
            if fig_pie:
                st.pyplot(fig_pie)
if __name__ == '__main__':
    main()
