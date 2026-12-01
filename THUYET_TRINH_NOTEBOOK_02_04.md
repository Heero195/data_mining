# Kịch bản thuyết trình Notebook 02 & Notebook 04

## 1. Notebook 02 — Học không giám sát (`02_unsupervised_anomaly.ipynb`)

**Mục tiêu:** Xây dựng hồ sơ hành vi mạng bình thường (Baseline) chỉ từ `67.343` mẫu `Normal` trong `KDDTrain+`, không dùng nhãn tấn công để mô hình có khả năng phát hiện hành vi lạ.

### Trình tự trình bày theo từng cell:
1. **Ô 1 — Lọc tập chuẩn & Chuẩn hóa:**
   - Tiền xử lý bằng `log1p`, `StandardScaler` và `OneHotEncoder`.
   - Chỉ trích xuất `X_normal` (`label == 'normal'`) làm dữ liệu nền.
2. **Ô 2 — Giảm chiều PCA ($\ge 90\%$ phương sai):**
   - Chỉ vào biểu đồ đường cong phương sai tích lũy: nén từ `122` chiều sau One-Hot xuống các thành phần chính giữ $\ge 90\%$ thông tin, giúp giảm nhiễu và tăng tốc tính khoảng cách.
3. **Ô 3 — Gom cụm & Ngưỡng phân vị 95%:**
   - **Mini-Batch K-Means ($K=8$):** Chia hành vi `Normal` thành `8` cụm đại diện cho các dạng lưu lượng bình thường phổ biến.
   - **DBSCAN ($\varepsilon=2.5, MinPts=5$):** Đo mật độ điểm và nhận diện các điểm biên/nhiễu (`-1`).
   - **Mahalanobis vs Euclidean & Ngưỡng $\tau_{95}$:** Dùng khoảng cách Mahalanobis với ma trận hiệp phương sai điều chuẩn $\Sigma_{\text{reg}} = \Sigma + 10^{-4}\mathbf{I}$ để xét tương quan giữa các chiều, chọn ngưỡng cắt tại phân vị thứ 95.
   - **Biểu đồ KDE cuối cell:** Đường phân phối `Normal` (xanh) nằm gọn bên trái ngưỡng cắt 95%, còn `Attack` (đỏ) lệch hẳn sang phải.

---

## 2. Notebook 04 — Đánh giá Zero-Day & Quy tắc OR (`04_zero_day_evaluation_siem.ipynb`)

**Mục tiêu:** Kiểm thử thực tế trên toàn bộ `KDDTest+` (`22.544` mẫu), tách riêng nhóm **17 loại tấn công mới chưa từng có trong tập Train (Zero-Day)** để so sánh **Hybrid** với **Random Forest**.

### Trình tự trình bày theo từng cell:
1. **Ô 1 — Chống rò rỉ dữ liệu & Tách 17 loại Zero-Day:**
   - `scaler` và `encoder` chỉ `fit` trên `KDDTrain+` rồi `transform` lên `KDDTest+`.
   - Đánh dấu tập `NOVEL_ATTACKS` gồm 17 chữ ký mới (`apache2`, `mailbomb`, `mscan`, `httptunnel`, `snmpgetattack`, `xterm`...).
2. **Ô 2 — Huấn luyện song song Hybrid vs Random Forest nhị phân (`rf_bin`):**
   - Nhánh không giám sát **Hybrid**: kết hợp **Euclidean + Mahalanobis + DBSCAN** thành điểm bất thường $[0, 100]$, so với ngưỡng phân vị 95.
   - Nhánh có giám sát **`rf_bin`**: `RandomForestClassifier(n_estimators=50, max_depth=12)`.
3. **Ô 3 & Ô 4 — Bảng tổng hợp & 2 biểu đồ so sánh:**
   - **Bảng 1 & Biểu đồ 1:** So sánh `Known Attack Recall`, `Zero-Day Recall` và `FPR`. Cho thấy Random Forest mạnh trên tấn công đã biết nhưng giảm mạnh trên Zero-Day; Hybrid giữ được khả năng phát hiện hành vi mới.
   - **Bảng 2 & Biểu đồ 2:** Soi chi tiết tỉ lệ phát hiện trên từng loại trong 17 tấn công Zero-Day của `KDDTest+`.
4. **Ô 5 — Quy tắc kết hợp OR (`Hybrid OR rf_multi`):**
   - Công thức:
     $$\hat{y}_{\text{OR}} = \mathbb{I}\big(\hat{y}_{\text{Hybrid}} = 1 \;\lor\; \hat{y}_{\text{RF-Multi}} \ne \text{Normal}\big)$$
   - **Thông điệp chốt:** Quy tắc OR kết hợp thế mạnh bắt tấn công đã biết của Random Forest đa lớp (`rf_multi`) và thế mạnh phát hiện hành vi lạ của Hybrid, giúp nâng tổng số tấn công phát hiện được trong khi tỉ lệ báo nhầm (FPR) chỉ tăng nhẹ.

---

## 3. Kiểm chứng nguyên tắc chống Data Leakage trong Notebook 04

**Kết luận:** Notebook 04 **tuân thủ hoàn toàn** nguyên tắc không học lỏm phân phối tập Test:
- **Chuẩn hóa & Mã hóa (Ô 1):**
  - `X_train`: dùng `scaler.fit_transform(...)` và `encoder.fit_transform(...)` trên `df_train`.
  - `X_test`: chỉ dùng `scaler.transform(...)` và `encoder.transform(...)` trên `df_test`.
- **Mô hình Hybrid & Ngưỡng cắt (Ô 2):**
  - `pca.fit_transform(X_train_normal)`, `kmeans.fit(X_pca_norm)`, `cov`/`inv_cov`, `DBSCAN` và các ngưỡng `thresh_euc`, `thresh_mah`, `thresh_hybrid` đều chỉ học từ `KDDTrain+`.
  - Khi dự đoán trên `KDDTest+`, chỉ gọi `pca.transform(X_test)` và `nn_core.kneighbors(X_pca_test)` rồi so với ngưỡng đã chốt từ tập Train.

