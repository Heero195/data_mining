# 🎓 KỊCH BẢN BẢO VỆ PROJECT NIDS (NSL-KDD)

## 1. Bảng đối chiếu 1–1 giữa 4 yêu cầu Task & Notebook cần mở

| Yêu cầu trong Task | Mở Notebook nào & Chỉ vào đâu | Điểm nhấn cần nói |
| :--- | :--- | :--- |
| **1. Preprocess network traffic data** *(encode protocols, normalize packet stats)* | `notebooks/01_preprocess_eda.ipynb` *(Mục 2 & Mục 3)*<br>*(kèm `notebooks/00_verify_dataset_nslkdd.ipynb` chứng minh dữ liệu gốc)* | • `log1p` nén 3 cột lệch phải (`src_bytes`, `dst_bytes`, `duration`).<br>• `StandardScaler` chuẩn hóa 38 cột số (`normalize packet stats`).<br>• `OneHotEncoder` mã hóa 3 cột chữ (`protocol_type`, `service`, `flag` $\rightarrow$ 84 cột nhị phân, `encode protocols`), ra ma trận **`(125.973 × 122)`**, chỉ `.fit()` trên Train để chống Data Leakage. |
| **2. Combine clustering (DBSCAN/K-Means) and distance metrics (Mahalanobis/Euclidean) to isolate anomalous connections** | `notebooks/02_unsupervised_anomaly.ipynb` *(Mục 1 & Mục 2)*<br>+ `notebooks/04_zero_day_evaluation_siem.ipynb` *(Mục 2 – Phần A)* | • Chỉ học trên **`67.343` mẫu `Normal`**.<br>• `PCA` nén 122 $\rightarrow$ `17` chiều (`90,96%` phương sai).<br>• Kết hợp `K-Means` ($K=8$) + `DBSCAN` + khoảng cách `Euclidean` (`4.15`) & `Mahalanobis` (`4.01`) ở ngưỡng 95% + **Biểu đồ KDE** tách `Normal` vs `Attack`, và công thức gộp `Score_Hybrid` ở Notebook 04. |
| **3. Compare unsupervised anomaly detection against supervised models** | `notebooks/03_supervised_classification.ipynb` *(Random Forest 5 lớp)*<br>*(+ `notebooks/03b_cv_tuning.ipynb` nếu thầy hỏi CV/Tuning)*<br>+ `notebooks/04_zero_day_evaluation_siem.ipynb` *(Bảng 1, Biểu đồ 1 & Mục 5 Quy tắc OR)* | • **RF (Có giám sát)** mạnh trên tấn công đã biết (**`75.61%`**), nhưng yếu trên Zero-Day (**`25.97%`**).<br>• **Hybrid (Không giám sát)** bắt Zero-Day vượt trội (**`61.25%`**).<br>• **Kết hợp OR (`Hybrid OR rf_multi`)** đạt tổng Recall **`82.19%`**, Precision **`93.77%`**. |
| **4. Evaluate detection capability on novel attack signatures** | `notebooks/04_zero_day_evaluation_siem.ipynb` *(Ô 1 `NOVEL_ATTACKS`, Bảng 2 & Biểu đồ 2)* | • Đánh giá riêng trên **`17` chữ ký tấn công mới (`3.750` mẫu)** chưa từng có trong Train.<br>• Soi từng loại (`apache2` `78.3%`, `mscan` `78.6%`, `processtable` `69.3%`, `httptunnel` `62.4%`...) để thấy Hybrid bắt được nơi RF bị `0%`–`11%`, và **OR** nâng Zero-Day Recall lên **`65.95%`**. |

---

## 2. Kịch bản nói từng Notebook

### 🔹 Notebook 00 — `notebooks/00_verify_dataset_nslkdd.ipynb` (~1 giây)
> *"Thưa thầy, Notebook 00 này chỉ đọc thẳng từ 2 file dữ liệu gốc NSL-KDD (chưa chuẩn hóa hay train gì cả) để kiểm chứng 3 số liệu nền:*
> 1. ***Ô 1:*** `KDDTrain+` có **125.973 mẫu**, `KDDTest+` có **22.544 mẫu**, mỗi mẫu **43 cột** (41 đặc trưng + `label` + `difficulty` theo chuẩn UNB NSL-KDD). Mỗi dòng tương ứng với **1 phiên kết nối mạng** giữa máy nguồn và máy đích.*
> 2. ***Ô 2:*** Lấy tập nhãn tấn công của Test trừ đi Train cho thấy có **đúng 17 loại tấn công mới (Zero-Day, tổng 3.750 mẫu)** mà số mẫu trong Train đều bằng **0** (do trong 22 loại ở Train có 2 loại `spy`, `warezclient` không có ở Test nên phép trừ đúng là $37 - 20 = 17$).*
> 3. ***Ô 3:*** Bảng phân bố 5 nhóm cho thấy tập Train mất cân bằng nặng (`R2L` 995 mẫu, `U2R` chỉ 52 mẫu) và tập Test gồm **9.711 Normal + 12.833 Attack** ạ."*

---

### 🔹 Notebook 01 — `notebooks/01_preprocess_eda.ipynb`
> *"Thưa thầy, Notebook 01 làm 2 việc: **khảo sát vấn đề của dữ liệu (EDA)** và **tiền xử lý chuẩn hóa** trước khi đưa vào mô hình:*
> 1. ***Phân bố lớp mất cân bằng nặng & Dịch chuyển phân phối:*** Trên bảng và biểu đồ, tập `KDDTrain+` (`125.973` mẫu) chủ yếu là `Normal` (`67.343`) và `DoS` (`45.927`), trong khi **`R2L` chỉ có `995` mẫu (`0,79%`)** và **`U2R` chỉ có `52` mẫu (`0,04%`)**. Sang `KDDTest+` (`22.544` mẫu), tỉ lệ `R2L` tăng vọt lên **`12,81%` (`2.887` mẫu)** kèm `17` loại tấn công mới. **Đây chính là cơ sở thực nghiệm** khẳng định nếu chỉ dùng học có giám sát (Random Forest) chắc chắn sẽ bỏ sót tấn công mới và các lớp ít mẫu; bắt buộc phải kết hợp thêm nhánh **Không giám sát** (chỉ học khuôn mẫu `Normal`, thấy lạ là báo) để bù vào.*
> 2. ***Xử lý lệch phân phối bằng `log1p`:*** Biểu đồ `src_bytes` trước xử lý bị lệch phải cực mạnh (từ `0` tới hàng tỷ byte); sau khi biến đổi `log1p`, phân phối co gọn lại gần chuẩn hơn để các thuật toán khoảng cách không bị nhiễu.*
> 3. ***Chuẩn hóa chống Data Leakage:*** Áp dụng `StandardScaler` (cho 38 cột số) và `OneHotEncoder` (cho 3 cột chữ `protocol_type`, `service`, `flag` $\rightarrow$ 84 cột nhị phân) — **chỉ `.fit()` trên tập Train** rồi mới `.transform()` sang Test — tạo ra ma trận **`(125.973 × 122)`** đặc trưng ạ."*

---

### 🔹 Notebook 02 — `notebooks/02_unsupervised_anomaly.ipynb`
> *"Thưa thầy, ở Notebook 02 nhóm em xây dựng nhánh **Học không giám sát** để phát hiện hành vi bất thường mà **không dùng nhãn tấn công**:*
> 1. ***Lọc tập nền `Normal` (Bước 1):*** Từ `125.973` mẫu của `KDDTrain+`, em chỉ lọc lấy **`67.343` mẫu `Normal` (`53,46%`)** để mô hình học đúng khuôn mẫu lưu lượng bình thường.*
> 2. ***Giảm chiều PCA (Bước 2):*** Nén từ `122` chiều sau tiền xử lý xuống còn **`17` thành phần chính**, bảo toàn **`90,96%`** lượng thông tin, giúp giảm nhiễu và tính khoảng cách nhanh hơn.*
> 3. ***Gom cụm & Đặt ngưỡng 95% (Bước 3):*** Em dùng **Mini-Batch K-Means (`K=8`)** tìm 8 tâm cụm bình thường, kết hợp **DBSCAN** kiểm tra mật độ (phát hiện `2,33%` điểm biên/nhiễu) và đo khoảng cách **Mahalanobis** (xét ma trận hiệp phương sai giữa các chiều). Lấy ngưỡng phân vị **95%** trên tập chuẩn được **`Mahalanobis = 4.01`** (và `Euclidean = 4.15`).*
> *Nhìn vào **biểu đồ KDE cuối cùng**, đường phân phối `Normal` (xanh) co gọn bên trái vạch đỏ `4.01`, còn `Attack` (đỏ) lệch hẳn sang phải — chứng tỏ mô hình tách tốt hành vi bình thường và bất thường ạ."*

---

### 🔹 Notebook 03 & 03b — `notebooks/03_supervised_classification.ipynb` & `notebooks/03b_cv_tuning.ipynb`
> *"Thưa thầy, em tách `03` và `03b` thành 2 file để tiện khi demo trực tiếp:*
> - **`03_supervised_classification.ipynb`** là bản chạy nhanh (~3 giây) để minh họa ngay trên lớp mô hình **Random Forest 5 lớp**, Ma trận nhầm lẫn và Top 10 đặc trưng quan trọng nhất (`Train 99,81%`, `Test 74,96%`).*
> - **`03b_cv_tuning.ipynb`** là phần kiểm chứng quy trình ML chuẩn theo `ml_workflow.pdf` (gồm **Dummy Baseline `53,46%`**, **5-Fold Cross-Validation `99,74% ± 0,03%`** và **Grid Search Tuning** 12 cấu hình trên `KDDTrain+` giúp Macro-F1 CV tăng lên **`94,49%`**, kéo Recall của `R2L` lên `0,06` và `U2R` lên `0,12` trên Test). Vì bước này phải train lặp lại hàng chục lần (mất ~3–4 phút) nên em tách riêng ra `03b` và chạy lưu sẵn kết quả để thầy kiểm tra bất cứ lúc nào mà không làm gián đoạn lúc demo ạ."*

---

### 🔹 Notebook 04 — `notebooks/04_zero_day_evaluation_siem.ipynb`

#### Điểm khác biệt cốt lõi giữa 2 mô hình:
| Mô hình | Dữ liệu dùng để HỌC (trong `KDDTrain+`) | Học mấy loại tấn công? |
| :--- | :--- | :--- |
| **Random Forest** *(Có giám sát)* | Học trên **toàn bộ `125.973` mẫu** (`Normal` + tấn công) | Học **cả `22` loại tấn công** (`20` loại chung + `spy`, `warezclient`) để biết mặt từng loại. |
| **Hybrid** *(Không giám sát)* | **Chỉ lọc `67.343` mẫu `Normal`** để học (`X_train[y_train_bin == 0]`) | Học **`0` loại tấn công nào cả!** Chỉ học duy nhất khuôn mẫu của lưu lượng bình thường. |

#### Cách chứng minh khi thầy hỏi *"Sao Zero-Day Recall của Random Forest chỉ có `25.97%`?"*
1. **Chứng minh RF học rất kỹ 22 loại ở Train (`03b_cv_tuning.ipynb`):** 5-Fold CV trên `KDDTrain+` đạt **`99.74% ± 0.03%`**, và trên 20 loại đã biết ở Test (`mask_known`, `9.083` mẫu) RF đạt **`75.61%`**.
2. **Chứng minh 17 loại mới có `0` mẫu trong Train (`00_verify_dataset_nslkdd.ipynb`):** Toàn bộ cột `Số mẫu trong KDDTrain+` đều bằng `0`.
3. **Chứng minh từng loại mới kéo RF xuống `25.97%` (Bảng 2 của `04_zero_day_evaluation_siem.ipynb`):** Những loại mới hoàn toàn khác biệt như `mailbomb` (`293` mẫu $\rightarrow$ **`0.0%`**), `snmpguess` (`331` mẫu $\rightarrow$ **`0.0%`**), `snmpgetattack` (`178` mẫu $\rightarrow$ **`0.0%`**), `processtable` (`685` mẫu $\rightarrow$ **`5.7%`**), `httptunnel` (`133` mẫu $\rightarrow$ **`11.3%`**) bị RF đoán nhầm thành Normal, kéo trung bình xuống `25.97%`.
4. **Chốt lại giá trị của Hybrid & Quy tắc OR:**
> *"Chính con số **`25.97%`** này là bằng chứng thực nghiệm rõ nhất cho thấy học có giám sát đơn lẻ bị yếu khi gặp Zero-Day, và là lý do nhóm em kết hợp thêm **Hybrid (`61.25%`)** bằng **quy tắc OR** để kéo **Zero-Day Recall lên `65.95%`** và **tổng Recall lên `82.19%`** (Precision `93.77%`) ạ."*

