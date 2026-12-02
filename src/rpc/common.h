#ifndef BITCOIN_RPC_COMMON_H
#define BITCOIN_RPC_COMMON_H
#include "../../secp256k1/include/secp256k1.h"

#include <cstdint>
#include <sstream>
#include <string>
#include <unordered_map>
#include <vector>

class SecPair
{
public:
    unsigned char m[32] = {0};
    unsigned char n[32] = {0};
    bool rand();
    bool operator==(const SecPair& other) const;
};

class RhoPoint : public SecPair
{
public:
    secp256k1_pubkey x;
    bool rand();
};

// 64字节对齐（一条缓存行），避免多线程下 rs[] 数组相邻元素的伪共享
class alignas(64) RhoState : public RhoPoint
{
public:
    uint64_t times;
};

// 运行模式（由 main 命令行参数设置）：
// 1 = 仅CPU单线程，不启动CUDA
// 2 = CUDA启动，每核心1线程(multiple=1)，CPU启动 1/4 核数线程（默认）
// 3 = CUDA启动，每核心2线程(multiple=2)，CPU启动 1/2 核数线程
// 4 = CUDA启动，CPU启动 核数-2 线程（blockSize 与运行模式无关, 见 cuda.cu 的
//     get_optimal_block_size）
extern int g_run_mode;

// GPU 跑哪一路 (命令行 -edge 切换, 默认 false = 生产路)。
//   false -> rho_play()       : 40 位判据, 命中进 DistinguishablePoints.txt + 换预备队
//   true  -> dp32_edge_play() : 32 位判据, 写边表 Dp32Edge.txt, 状态落 Dp32EdgeState.txt
// ⚠ 两路**互斥**, 不能同时启动: 它们各自在入口构造一个 DpManager, 而 DpManager 的
//   构造函数往**同一个** __device__ 符号 dp_device_buffer 写设备指针 —— 后构造的会
//   覆盖前一个, 先构造那条路的 DP 命中就静默落进别人的缓冲区。break_flag_dev 同理。
//   要长期同时跑, 必须先把这两套设备符号按路拆开。
extern bool g_use_edge_play;

void set_int256(unsigned char* cn, const char* n);
void set_int(unsigned char* cn, int64_t n);
void create(const secp256k1_context* ctx, secp256k1_pubkey* pk, const unsigned char* m, const unsigned char* n);
int check(const secp256k1_context* ctx, const secp256k1_pubkey* pk, const unsigned char* m, const unsigned char* n);
std::string get_time();

// ---------------------------------------------------------------------------
// 数据目录: 日志 / 状态 / 库 / DP 表全部落在它下面
//
// 历史上所有路径都写死 "D:\\...": 盘上那份积累了几百 GB 的状态就在那儿。现在改成
// **一律 = exe 所在目录** —— 文件长在 exe 旁边, 整个目录拷走就把状态带走了。
// 不再探测 D:\ 盘存不存在 (那层判断没有实际价值, 只是多一个分支和一个需要解释的
// 双档行为)。
//
// 目录只算一次 (函数内静态, C++11 起线程安全), 结果缓存在 data_dir() 里, **带尾部
// 路径分隔符**; data_file() 拼叶子文件名, 并且顺手把叶子前面那段子目录建出来
// (lambda_map 这种), 免得调用方各自 create_directory。
//
// 代价要知道: 数据跟 exe 绑在一起 —— 换个构建目录 (Debug/Release)、或者重编一次被
// 清目录, 状态就"看不见"了 (不是丢了, 是在旧 exe 旁边)。所以想在构建目录之间共享
// 数据的话, 请把数据的家目录做符号链接/目录联接, 或始终用同一个构建目录。
// ---------------------------------------------------------------------------
const std::string& data_dir();
std::string data_file(const char* leaf);

// 把文件内容真正刷到物理介质 (= POSIX fsync / Windows FlushFileBuffers)。定义在
// blockchain.cpp。ofstream::flush 只交给操作系统页缓存, 掉电就丢, 所以凡是"重启后
// 绝不能重发/绝不能丢"的状态 (CPU 侧换起点游标、源库墓碑、已征召库) 写完都要再刷一次。
// 写完并 close 之后再调; 返回 false 表示刷不下去 (文件不存在/被占用/介质报错)。
bool fsync_path(const std::string& path);

// ---------------------------------------------------------------------------
// 控制台输出 (UTF-8 安全)
//
// 源码里的字符串是 UTF-8 (MSVC 带 /utf-8), 而中文 Windows 的控制台活动代码页是
// 936(GBK): 把 UTF-8 字节直接丢出去, 屏幕上就是 "婧愬簱" 这种乱码。PowerShell 抓子
// 进程输出时也一样花 —— 它按启动时抓下的 [Console]::OutputEncoding (就是 OEM 代码页)
// 解码, 所以 pipe 里也照样乱。凡是**给人看**的中文控制台输出都走下面这两个入口, 由
// 它们按出口转码 (控制台走 WriteConsoleW, 管道按 OEM 代码页转码); 反过来, 写进日志
// 文件的文本一直是 UTF-8, 不要用这两个入口。
//   cprint()  << "中文 " << n << std::endl;    // 流式
//   cprintf("中文 %d\n", n);                   // printf 式
// 定义在 rpc/blockchain.cpp。
void cprint_write(const std::string& utf8);
void cprintf(const char* fmt, ...);

// cprint(): 一行拼完再一次性写出 (逐段转码会把一行拆得七零八落)。临时对象在整条
// 表达式结束时析构, 所以不用自己 flush; 拷贝/移动都删掉, 免得一条话印两遍。
//
// nvcc 不编这一层 (__CUDACC__ 在 nvcc 的 host/device 两遍里都有): cuda.cu 里用
// cprintf 就行, 免得 std::ostringstream 这种纯主机东西进了设备编译。
#ifndef __CUDACC__
class CPrintStream
{
public:
    CPrintStream() = default;
    CPrintStream(const CPrintStream&) = delete;
    CPrintStream(CPrintStream&&) = delete;
    template <typename T> CPrintStream& operator<<(const T& v)
    {
        m_ss << v;
        return *this;
    }
    // std::endl / std::flush 是函数模板, 上面那个按类型推导的重载收不了 (T 推不出来),
    // 单独给这种"吃流吐流"的操纵符开一个重载。真正写盘/写屏幕在析构里, 这里的 flush
    // 只作用于内部缓冲, 无所谓。
    CPrintStream& operator<<(std::ostream& (*manip)(std::ostream&))
    {
        manip(m_ss);
        return *this;
    }
    ~CPrintStream() { cprint_write(m_ss.str()); }

private:
    std::ostringstream m_ss;
};
inline CPrintStream cprint() { return CPrintStream(); }
#endif

void break_rho(bool value);

// ---------------------------------------------------------------------------
// 计算暂停: 有人在用这台机器就停算
//
// 触发端在 test/main.cpp 的控制台热键 (Ctrl+Alt+/ 隐藏窗口, 且要等隐藏满 5 分钟才
// 开始检测键鼠 —— 刚按完热键的那些操作不算"有人在用"), 这里只
// 负责"立/撤旗子"和一个等待点。刻意做成**极简**: 一个原子布尔 + 一个 sleep 轮询,
// 不用 mutex/condition_variable —— 暂停的粒度本来就是"一轮" (CPU 一轮微秒级,
// GPU 一轮分钟级), 200 ms 轮询的唤醒延迟完全无关紧要, 却省掉了丢唤醒、锁序、
// 停机时先放行再 join 这一整类麻烦。
//
// 提示只印控制台, **不写 iLog**: 这两件事跟生产数据无关, 落进日志只会把日志刷得
// 看不清。(日志里的进度/命中行那才是需要回溯的东西。)
//
// 落盘靠的是**调用点位置**: 每个循环体末尾本来就有自己的落盘动作
//   CPU   : flush + barrier -> on_barrier -> saveStates()
//   GPU   : save_edges() / save_dps() / save_RhoStates_dev()
// 等待点放在这之后, 所以"停"天然等于"先落盘, 再停"。
//
//   set_compute_pause(true)  -> 立旗子 + break_rho(true) 让当前这一轮尽早收尾;
//   set_compute_pause(false) -> 撤旗子 + break_rho(false) 重新发射内核;
//   compute_pause_active()   -> CPU 侧用它决定"这一轮要不要顺带存档";
//   wait_while_paused()      -> 停在这里直到撤旗子 (gameover 时也立刻返回)。
//
// 响应延迟 (从 set_compute_pause(true) 到内核真的停下来):
//   CPU : 一轮 (W 个 walker 各走一步, 微秒级) -> 立刻停在 barrier 之后的等待点;
//   GPU : 内核在 RHO_POLL_BATCHES (2^12 批) 的检查点上读旗子。W=24 下一批
//         ~587 us, 所以最坏 2^12 批 ≈ 2.4 s 收尾 (原来是 2^18 批 ≈ 2.6 分钟)。
//         收尾之后照常走 save_edges / save_dps / save_RhoStates_dev。
//   所以整条链路的"停"是: 检测器最多 1 s + 内核最多 2.4 s + 落盘几秒。
//   (隐藏后的前 5 分钟不检测, 那段时间里不可能触发暂停。)
void set_compute_pause(bool pause);
bool compute_pause_active();
void wait_while_paused();

void rho_play();
// 定义在 rpc/cuda.cu (BUILD_BITCOIN_CUDA) 或 rpc/cuda_stub.cpp:
// 32 位 DP 起点漫游。与 rho_play 跑同一个核 rho_w<W,EDGE>、同一份 fun_add_w /
// add_dp_to_buffer / reset_start_point, 区别只有编译期那一档: 判据换成 32 位,
// 命中后换的是**随机起点**(不再是库里的下一个起点 —— 库已发放完毕, 也不依赖
// DpSource32all.bin), 所以活槽命中一次就退休、活槽数单调下降, 到 0 即收工。
// 每条可追溯的边 (起点索引 终点索引 m n) 追加到 Dp32Edge.txt, 状态落
// Dp32EdgeState.txt (文本)。每线程 walker 数 = RHO_EDGE_WALKERS。
void dp32_edge_play();
void validate_test();
void perf_test();
// 定义在 rpc/cuda.cu (BUILD_BITCOIN_CUDA) 或 rpc/cuda_stub.cpp: GPU 多 walker
// 批量求逆的基准测试, 由 perf_test() 调用
void perf_test_rho_gpu_walkers();
// 定义在 rpc/rho.cpp: libsecp256k1 版本的点加性能测试, 由 perf_test() 调用
void perf_test_libsecp256k1();
// 定义在 rpc/rho.cpp: 仿射点加的正确性验证 (与库公开 API 逐步对拍), 由 validate_test() 调用
void validate_rho_affine();
// 定义在 rpc/rho.cpp: 仿射点加 (libsecp256k1 内部 5x52 域) 的初始化,
// 必须在启动 worker 线程之前调用一次
void rho_affine_prepare();

// ---------------------------------------------------------------------------
// 预备队 (RhoStates_reserve) 的来源
//
// 池子的唯一用途: 某个 walker 命中可区分点时, 用池里对应槽位的一份独立点把它的
// (x, m, n) 整体顶替掉 (见 cuda.cu 的 reset_start_point), 让它从这份新起点继续走。
// 换起点跟"进环"无关 —— rho 的目标本来就是让轨迹走进环 (确定性步进 + 状态有限,
// 轨迹迟早进环), 这里只是给这个 walker 另配一份起点。
//
// 逻辑全在 rpc/rho.cpp (纯主机侧, 一行 CUDA 代码都不需要)。设备端只保留那份
// RhoStates_reserve 常量内存, 装载走 upload_RhoStates_reserve。
//
// 两种来源都不建账本: 每一轮现从来源处取一窗点, 取完就上传, 不记"谁在哪个槽位",
// 也不留履历。池子就是一扇滑动的窗 (与起点漫游路的 edge 池同一个套路)。
// ---------------------------------------------------------------------------

// 点的来源:
//   Random  每轮整窗换新随机点 (也就是改造前的行为)
//   Dp      可区分点: 32 位 DP 源库 DpSource32.bin 里的活记录 (库里 88.7 万条)。
//           **每轮都从槽位 0 起扫, 墓碑跳过**, 取前 N 条 —— 不需要任何游标或账本:
//           被征调用掉的点当场立墓碑, 于是"活记录"就是"还没用过", 上一轮取了没被
//           征调的下轮仍在队首 (原样重发, 一条不丢)。
// 当前的生产配置是整池统一 (见 rho.cpp 的 g_reserve_source)。
//
// ⚠ 原来还有第二种来源 Special (adds_pub 的 256 条 + k*G 阶梯), 已整个搬到 **CPU 侧**
//   (命令行 -cpusource 2, 见下面 g_cpu_start_source)。GPU 预备队只剩上面两路, 于是
//   它**不再落任何状态文件** —— 两类都没有跨进程进度可丢 (Random 无进度, Dp 的进度
//   就是源库墓碑位图)。曾经为 Special 游标准备的 RhoReserve.txt 也已随之取消。
enum class ReserveSource {
    Random,
    Dp,
};

// 当前配置的来源 (定义在 rho.cpp)。名字给日志用。
ReserveSource reserve_configured_source();
const char*   reserve_source_name(ReserveSource s);

// 建池。slots = DP 缓冲区的槽位数 (cuda.cu 的 dp_buffer_size, 由 rho_play 传进来),
// 只建一次。persistent = 是不是生产路径: 只影响"3 类能不能真改盘上那两个 .bin"
// 与"启动对账要不要跑" (生产路径 rho_play 传 true; validate 一律 false, 免得自检
// 动到生产库)。
void init_reserve_pool(size_t slots, bool persistent = false);
// 每轮开跑前调一次: 从来源现取一窗点 + 整块传进设备常量内存。
void init_RhoStates_reserve();
// 轮末结算: 这一轮设备换起点了 dp_count 次 (注意不是**记录条数** —— GLV 之后一条
// walker 一次命中可产生 1~3 条记录, 但只消费一个池位; 设备端由 reset_start_point
// 的独立计数器 dp_reset_count 数着, 主机用 DpManager::last_reset_count() 取)。
// 只做一件事: 3 类被消费的那些池位对应的源库记录销账 (立墓碑 + 追加已征召库)。
void note_reserve_dps(unsigned int dp_count);
// 生产日志 (iLog.txt) 追加一行 —— 日志文件里的文本一律 UTF-8, 所以不走 cprint/
// cprintf 那一层。rport 那些会改变两个 .bin 条数的事件 (预备点被征召销账) 走这里。
// 定义在 blockchain.cpp; 日志没开 (g_log == nullptr) 时静默。
void ilog_line(const std::string& utf8);
// 定义在 cuda.cu: 把主机侧的槽位点整块拷进设备常量内存 RhoStates_reserve。
void upload_RhoStates_reserve(const RhoPoint* points, size_t count);

// 验证用 (都定义在 rho.cpp):
void validate_reserve_supplies();     // 3 类取点: 座标 -> 点自洽 + 从 0 起扫的确定性
void validate_cpu_start_points();     // CPU 侧序列: adds_pub 物化段 + k*G 阶梯口径
void validate_cpu_start_state();      // CPU 侧游标存档往返 + 坏档丢弃 (临时路径)
bool reserve_slot_sourced(size_t slot);   // 槽位这一轮的点是不是真来自来源
// 定义在 cuda.cu: 按**当前配置**把生产启动那一步 (建池 -> 取满 -> 上传) 走一遍并逐槽
// 核对 —— 换货源之后想知道"这套配置真能跑生产了吗"就调它, 不必跑全量 validate。
void validate_reserve_prod_config();

// 定义在 cuda.cu: 被征召的预备点"重走"探针 (入口 testmvp 120 892)。
//
// 一个预备点被征召时, 命中那条 walker 的 (x, m, n) 被整体换成这份点, 它从新起点接着
// 走, 轮末由 save_RhoStates_dev 落盘。所以这份点的轨迹上**必有** RhoState2.txt 里的
// 一条记录 (只要这条 walker 之后再没被换过)。这个探针拿已征召库尾部那几条点的原始
// (m, n) 当起点, 用生产核同一套步进 (fun_add_w, W=RHO_GPU_WALKERS 批量求逆) 往前走, 每步拿 (m, n)
// 去 RhoState2.txt 的 (m, n) 集合里查, 把"走了多少步 / 落在第几条"报出来。
//
// 只读: 不动设备内存, 不写任何文件, 不启动 play；不消耗/不修改那两个 .bin。
void rho_rewalk_probe();

// ---------------------------------------------------------------------------
// 32 位可区分点 (DP) 的源库 / 已征召库 / 全量库
//
// 判据: "n 位可区分点" = x 的低 n 位全 0 (x.data 按字节小端存坐标, 见 cuda.cu):
//   * 32 位判据: x 低 32 位全 0, 索引 = x 的 bit 32..95
//   * 40 位判据: x 低 40 位全 0, 索引 = x 的 bit 40..103 (= dp40_index_from_x 的返回值)
// 源库 DpSource32.bin 是从 data 目录下的 DistinguishablePoints*.txt 语料合并来的
// (那批语料是 32 位 DP), 合并由离线脚本完成 —— 与全量库 DpSource32all.bin 同一个,
// 应用内已经没有重建入口。一个点被征召之后在源库**原地立墓碑** (m/n 清零, 槽位不
// 回收, 文件长度不变) + 追加到已征召库 DpDrafted32.bin。墓碑不动位置 ⇒ 源库**永远
// 保持按索引升序**, 磁盘二分一直有效。三个文件同构: 24 字节头 + 定长 72 字节记录。
//
// 两个库记的是**同一批点**: 源库里被立墓碑的那条, 就是已征召库里追加的那条。什么
// 时候销这笔账: 拿这个点当起点的那份预备队员**被征召** (它那一记漫步走到 DL 端点,
// 由 reset_start_point 换掉) 的时候 —— 见 rho.cpp 的 retire_dp_slot。所以 3 类货源
// 每被用掉一个, 源库就少一条活的、已征召库多一条, 两库之和不变。
// 建库那一轮 (离线) 还写过一次已征召库: 语料里本身也是 40 位 DP 的那批不进源库,
// 直接计入已征召库。运行期的写作口只剩预备点被征召销账这一个。
// 漫步当场走出来的 40 位 DP 不归这两个库管 —— 它只写文本归档 _DPFile_name (见
// cuda.cu 的 save_dps), 那是采集结果的账。
//
// 全量库 DpSource32all.bin 跟上面两个不是一套账: 它是语料的**只读快照** —— 语料里
// 全部去重后的 32 位 DP (含本身就是 40 位 DP 的那 3,323 条) 按索引升序装在一个库里,
// 没有墓碑也没有征召销账, 运行期只用来跟语料对账。三个库同一套记录格式, 魔数同源。
// ---------------------------------------------------------------------------
constexpr const char* DP32_SOURCE_NAME   = "DpSource32.bin";
constexpr const char* DP32_DRAFTED_NAME  = "DpDrafted32.bin";
constexpr const char* DP32_ALL_NAME      = "DpSource32all.bin";
constexpr const char* DP32_SOURCE_MAGIC  = "DP32SRC1";
constexpr const char* DP32_DRAFTED_MAGIC = "DP32DRF1";
constexpr uint32_t    DP32_VERSION       = 1;

// 32 位 DP 起点漫游 (dp32_edge_play) 的两个文本落盘口 —— 故意用 txt 而不用 .bin,
// 方便直接翻看/核对:
//   Dp32Edge.txt      一行一条边, 空格分隔: "起点索引 终点索引 终点m 终点n"
//                     (起点索引 = 这条边是从哪个 32 位 DP 出发的, 用于跟踪)。
//                     ⚠ 边表**只**收可追溯的记录: 槽位活着 (握着库起点) 且 p 自己
//                     命中 32 位那一种, 所以新写出的行起点列恒为真实库索引。
//                     GLV 的 βp / β²p 和空槽 (随机起点) 上的点都追不到来源, 不进边表,
//                     而是改判 40 位落进 DistinguishablePoints.txt (见 cuda.cu 的 rho_w)。
//                     ⚠ **旧文件兼容**: 盘上现有文件里有约 7 万行起点列 = 2^64-1
//                     (EDGE_SRC_NONE) 的记录 —— 那是过去 βp / β²p 命中写下的, 新代码不再
//                     产生这类行, 但读侧 (testmvp 8 2) 必须继续接受, 当成“追不到来源”计数。
//   Dp32EdgeState.txt 每槽 4 行: x / m / n / 起点索引, 与 RhoState 文本格式逐字一致
//                     (第 4 行的 times 字段在这里被借用来存起点索引: 起点漫游不数
//                     步数, 所以 times 空着, 直接拿来放索引, 就能白嫖
//                     loadRhoState / save_RhoStates_dev 这一对读写函数)。
//                     这一列现在只用来区分两种槽: 非哨兵 = 活槽 (手上仍握着某个库 DP
//                     当起点, 还会再产一条可追溯的边), 哨兵 = 空槽 (随机起点, 只能命中
//                     40 位档案)。库里的起点已经全部派发完毕, 所以**不再从库里取新起点**,
//                     也没有游标要维护 —— 活槽命中一次就换成随机起点 (变空槽), 活槽数
//                     单调下降, 到 0 即收工。
//                     ⚠ 因此这份状态文件是**唯一**的活槽凭据 (库已不再发放起点, 丢了
//                     就没处再补)。备份/保住它比以往更重要。
//                     ⚠ 2026-12-02 压过一次: 用 D:\test_EC\edge_compact.ps1 把活槽全部
//                     搬到前部 (纯字节搬运, 不删不改不排序), 好让 RHO_EDGE_WALKERS
//                     从 32 降到 24 而不丢活槽。文件**仍保留 376,832 条** (多出的全是
//                     空槽, 留作以后回 W=32 的余地), 而 W=24 时只读/只走前 282,624 条
//                     —— loadRhoState 读到 total_points 为止, 超出部分不参与运算但
//                     每轮落盘时会被当 tail 原样重写, 所以文件条数不会变。
//                     ⇒ 看"活槽还剩多少"时只数前 282,624 条; 后面的必然全是空槽。
// 起点索引的哨兵值 EDGE_SRC_NONE 见 cuda.cu。
constexpr const char* DP32_EDGE_NAME       = "Dp32Edge.txt";
constexpr const char* DP32_EDGE_STATE_NAME = "Dp32EdgeState.txt";

// 头里的 records 既是条数也是完整性凭据: 跟文件长度对不上就说明被截断/写坏了。
#pragma pack(push, 1)
struct Dp32Header {
    char magic[8];
    uint32_t version;
    uint32_t record_size;
    uint64_t records;
};
struct Dp32Record {
    uint64_t index;          // 32 位判据下该点的索引
    unsigned char m[32];     // 大端原样
    unsigned char n[32];
};
#pragma pack(pop)
static_assert(sizeof(Dp32Header) == 24, "Dp32Header 必须是 24 字节");
static_assert(sizeof(Dp32Record) == 72, "Dp32Record 必须是 72 字节");

// 墓碑 (假删除): m 与 n 全 0 表示这条已被征召 —— 记录槽位留在原地, 文件长度不变,
// 读取方必须主动跳过。合法记录不可能是全 0 (create() 对 m=n=0 得到的是无效点,
// 语料里也没有这种记录), 所以全 0 是安全的哨兵值; index 保留不动, 方便定位。
// 注意: 头里的 records **仍然包含**墓碑条目, 否则与文件长度的对账会失败。
inline bool dp32_is_tombstone(const Dp32Record& r)
{
    for (int i = 0; i < 32; ++i) {
        if (r.m[i] != 0 || r.n[i] != 0) return false;
    }
    return true;
}

// ---------------------------------------------------------------------------
// 32 位 DP 库的运行时查询 (瘦索引)
//
// 两个库都是 "24 字节头 + 定长 72 字节记录"。运行时**不把记录留在内存**, 只把每条
// 记录的 index 字段抽出来建索引 (源库 886,948 条约 7.1 MB, 另加 111 KB 墓碑位图),
// 记录本体仍在盘上, 命中之后才按槽位读那 72 字节。**查找全程不碰磁盘二分。**
//   * 源库按索引升序且索引唯一 ⇒ index -> 槽位就是有序数组的下标 (内存里二分);
//     墓碑位图里标过的槽位, 连那 72 字节都不用读。
//   * 已征召库按征召顺序追加, **同一个 index 可能有多条** (不同 x) ⇒ index -> 槽位列表。
// 判等一律比 x 全值: index 只是 x 的 bit 32..95, 同一个 index 不一定是同一个点。
// ---------------------------------------------------------------------------
enum class Dp32File { Source, Drafted };

// 源库按索引查的结果: 不在库里 / 还在 (活的) / 已立墓碑
enum class Dp32Hit { Absent, Live, Tombstone };

class Dp32Store
{
public:
    // 载入两个库的索引。任一库读不了 (缺失 / 魔数 / 版本 / 记录长度 / 条数与文件长度
    // 对不上 / 源库不再升序) ⇒ 整体失败, 并把已建的索引清掉 —— 不做"尽力恢复"。
    // 两个路径都走 data_file(), 调用方一般直接传 data_file(DP32_SOURCE_NAME) 之类。
    // src_path 为空 ⇒ 用默认源库; drf_path 为空 ⇒ 只载前一个库: 全量库
    // DpSource32all.bin 就是这么载的 —— 它一个库装完语料里全部去重后的 32 位 DP,
    // 既没有已征召库也没有墓碑。(老接口用 nullptr 表示空, 现在统一用空串。)
    bool load(const std::string& src_path = std::string(),
              const std::string& drf_path = std::string());
    void unload();
    bool loaded() const { return m_loaded; }

    uint64_t src_count() const { return (uint64_t)m_src_keys.size(); }
    uint64_t drf_count() const { return m_drf_count; }
    uint64_t src_dead_count() const { return m_src_dead_n; }

    // 源库槽位的索引表 (升序去重, 槽位 = 下标)。漫步热路径不用它 —— 对账自测要把整张
    // 索引表跟语料去重后的索引集合逐条比 (条数相同但少了 A 多了 B, 光看条数看不出来)。
    const std::vector<uint64_t>& src_keys() const { return m_src_keys; }

    // 源库: 按索引取槽位 (索引唯一)。命中的槽位即使已墓碑也照样回填 slot。
    Dp32Hit src_find(uint64_t index, uint32_t& slot) const;
    // 源库槽位是不是墓碑 (纯内存位图, 零 I/O); 下标越界当作已墓碑
    bool src_dead(uint32_t slot) const;
    // 已征召库: 取同一索引下的全部槽位 (可能 0 条), 没有则返回 nullptr
    const std::vector<uint32_t>* drf_slots(uint64_t index) const;
    // 按槽位读一条记录 (命中之后才调; 一次 72 字节随机读, 不常开文件句柄)
    bool read(Dp32File which, uint32_t slot, Dp32Record& r) const;

    // ---- 生产侧的落盘写口 ----
    // 应用内只有这一个写口: 预备点被征召销账 (rho.cpp 的 retire_dp_slot)。那是
    // "这一条已经用过了": 先 drf_append 再 src_tombstone, 两笔账一起记。(离线建库脚本
    // 另算, 不在应用内 —— 应用内没有重建入口, 见下面 validate_dp32_corpus。)
    //
    // 源库立墓碑: 内存位图标死 + 文件里那条的 (m, n) 原地清零。**槽位与 index 都
    // 不动**, 所以源库依然按索引升序 (槽位 = 下标这条捷径不破)。已经是墓碑的槽位
    // 直接返回 false, 不重写文件。
    bool src_tombstone(uint32_t slot);
    // 追加到已征召库: 文件尾写一条 + 头里的 records 同步更新 + 索引入桶。
    // 同一个 index 可以有多条 (不同点), 桶里就是一个列表。
    bool drf_append(uint64_t index, const unsigned char* m, const unsigned char* n);
    // 3 类货源的按槽位取点: 从 cursor (源库槽位号) 起找下一条活记录, 墓碑跳过, 读到
    // r 并把 cursor 推到该槽位之后。取完 (或库没载入) 返回 false。
    // 槽位只增不减、墓碑不移位, 所以同一个持久游标在任何时刻都指同一条记录。
    bool src_next(uint32_t& cursor, Dp32Record& r) const;

    const std::string& src_path() const { return m_src_path; }
    const std::string& drf_path() const { return m_drf_path; }

private:
    bool load_impl();

    std::vector<uint64_t> m_src_keys;   // 升序, 槽位 = 下标
    std::vector<uint64_t> m_src_dead;   // 墓碑位图: 每 64 条一个 uint64_t
    std::unordered_map<uint64_t, std::vector<uint32_t>> m_drf;
    uint64_t m_src_dead_n = 0;
    uint64_t m_drf_count = 0;
    std::string m_src_path;
    std::string m_drf_path;
    bool m_loaded = false;
};

// 全局唯一实例, 以及幂等载入。漫步热路径用它查。
//
// 载入结果只说给控制台听 (走 cprint, 见上): 每次启动都有的例行一行, 留在生产日志
// iLog.txt 里没有价值 (库里有几条, 看那两个 .bin 的大小即可)。
// 载入**失败**是异常, 除控制台外还会记进生产日志。载入是幂等的, 最多印一次。
Dp32Store& dp32_store();
bool dp32_store_init();

// 32 位判据: x 低 32 位全 0 时回填 index = x 的 bit 32..95 并返回 true (定义在
// blockchain.cpp)。3 类货源从源库取出记录后用它复核"这条记录确实是 32 位 DP"。
bool dp32_test(const secp256k1_pubkey& pk, uint64_t& index);

// GLV 三个轨道代表的 host 侧实现 (定义在 blockchain.cpp):
// out[j] 是记录 (m, n) 乘 lambda^j 之后那个点的 32 字节 x (ge_storage 小端 4x64,
// 与设备端 uint256_t 逐字节一致), j = 0/1/2。
// lambda^3 = 1 (mod N); 群上是 phi(P) = lambda*P, 域上就是 x -> beta*x。
// 设备端把这三个 x 分别送进 DP 判据 (cuda.cu 的 glv_orbit_x), 两边由 validate_glv
// 逐字节对拍, 保证 beta 与 lambda 是同一个自同构。
void glv_orbit_x_host(const secp256k1_context* ctx, const SecPair& sp, unsigned char out[3][32]);

// 自测: 合成库的载入/查找/墓碑/同索引多桶 + 6 个坏库用例 + 真库抽样复算。
// 定义在 blockchain.cpp (要对 x 全值复算, 需要 create)。由 validate_test() 调。
void validate_dp32_store();

// 自测: 库与 data 语料对账。语料侧的读法/抽样/报告两种口径完全一样, 只有"库侧怎么
// 查"不同 —— 所以下面这个目标只是库侧口径的开关:
//   TwoLib: 源库 + 已征召库。条数口径 (源库活记录) + (已征召库条数) == 语料去重后的
//           条目数; 语料里的 40 位点必定在已征召库, 其余点 = 源库一条活记录, 或者
//           已被征召销账立了墓碑 (那时已征召库里必有同一条)。
//   AllLib: 全量库 DpSource32all.bin。一个库装完语料里全部去重后的 32 位 DP (含 40 位
//           那批, 无墓碑) ⇒ 条数口径就是 库条数 == 语料去重后的条目数。
// 两种口径都每个语料文件均分抽 8 条现算 x 定位 (索引 + m/n 逐字节对), 并额外从 40 位
// 索引里挑 8 个靶子单独扫一遍, 保证"40 位那批"这条路径一定被走过。定义在 blockchain.cpp,
// 由 validate_test() 调 (默认 TwoLib), 也可用 testmvp 120 889 (TwoLib) /
// testmvp 120 888 (AllLib) 单独触发。
enum class Dp32CorpusTarget { TwoLib, AllLib };
void validate_dp32_corpus(Dp32CorpusTarget target = Dp32CorpusTarget::TwoLib);

// ---------------------------------------------------------------------------
// 同线程多 walker
//
// 一个线程串行推进 W 个互相独立的随机游走。它的全部意义在于: 每个 walker 每步
// 都要做一次域模逆, 而同一线程内 W 个分母可以凑成一批只求一次逆 (Montgomery
// 批量求逆), 于是每点的模逆成本从 1 次降到 1/W 次。这一点跨线程做不到 ——
// 线程之间没法把分母凑到一起去。
//
// 代价是每点多了约 3 次域乘 (前缀积 + 回溯), 所以 W 越大摊得越薄, 但收益迅速
// 递减。具体取几由实测决定: perf_test_rho_affine_walkers() 在同一个进程里把
// 1/8/16/24/32 各跑一遍 80 万点, 首尾各跑一次 W=1 作漂移对照。
//
// ==== GLV 之后的重测 (2026-12-01, 同进程两遍) ====
// ⚠ 下面旧表 (713k … 4124k) 是 2026-09-16 量的, 而 GLV 是 2026-10-30 才进
//   rho_affine_dp 热路径的 (每点恒定多算一次 beta*x 域乘 + 两次 normalize +
//   三次 40 位判据)。所以旧表是 GLV **前**的数, 不可再引用, 已重测:
//
//     W       rep1        rep2        两遍均值      相对 W=1
//     1       727,934     711,743       719,839       1.00x
//     8     2,693,602   2,605,863     2,649,733       3.68x
//     16    3,361,344   3,225,806     3,293,575       4.58x
//     24    3,703,666   3,493,414     3,598,540       5.00x
//     32    3,846,153   3,669,724     3,757,939       5.22x
//   漂移对照 (每遍末尾再跑一次 W=1):  rep1 743,494   rep2 707,338
//
// rep2 整体比 rep1 慢 2~4% (笔记本降频), 所以**只有同一遍内的比值可信**,
// 绝对值取两遍均值。同遍内的关键比值两遍一致:
//     W32/W16 = 1.144 / 1.138      W32/W24 = 1.038 / 1.050
//     W24/W16 = 1.102 / 1.083
//
// 拟合 a + b/W (两遍均值) 得 a≈184ms, b≈928ms, **天花板约 4.35M pts/s**。
// 对比 GLV 前的 a≈169ms: 固定项贵了 15ms / 80 万点 ≈ **19 ns/点**, 这就是 GLV
// 在 CPU 侧的净代价 (GPU 侧是每点约一次 mul_mod, 见 cuda.cu 的估算)。
// 结论: **GLV 没有改变曲线形状, 峰值仍在 W=32** —— 它只把整条曲线压低 ~7%,
// 因为抬高的是固定项 a, 而随 W 下降的 b/W 那一项没变 ⇒ 大 W 反而更划算了
// (W32/W16 从 GLV 前的 1.129 变成 1.14)。
//
// W 越大线程总吞吐越高, 但单条链的推进速度 = 线程吞吐 / W, W 越大越慢
// (按两遍均值):
//     W=16 每链 ~206k 步/s (3294k / 16)
//     W=24 每链 ~150k 步/s (3599k / 24)
//     W=32 每链 ~117k 步/s (3758k / 32)
// (W=2 每链 605k 那一条是 GLV 前量的, 该档已从跑批里去掉; 要复现加回
//  bench_rho_walkers<2> 即可。)
// 于是按线程分工, 两个常量各自可调 (可用值 1/2/4/8/16/24/32):
//   - 线程0 用 RHO_WALKERS0 = 2: 单链速度优先。模式1 (仅CPU单线程)
//     也只有线程0, 同样是这个宽度;
//   - 其余线程用 RHO_WALKERS = 32: **实测吞吐最大的那一档** (3758k pts/s)。
//     代价是单链速度只有 W=16 的 57% —— 这些线程本来就不看单链速度;
//     资源上 1024 = 2 + 32 x 31 ⇒ 线程上限 32, 已覆盖全部运行模式 (最多的
//     模式4 也只要 hw-2 = 14)。
// ---------------------------------------------------------------------------

// 已显式实例化的最大宽度 (rho.cpp 实例化了 1/2/4/8/16/24/32, 取别的值会链接失败)
constexpr int RHO_WALKERS_MAX = 32;

// 线程0 的 walker 数 (单链速度优先, 见上)。
constexpr int RHO_WALKERS0 = 2;
// 其余线程的 walker 数 (总吞吐优先, 取实测最大档)。
constexpr int RHO_WALKERS = 32;
static_assert(RHO_WALKERS0 >= 1 && RHO_WALKERS0 <= RHO_WALKERS_MAX, "RHO_WALKERS0 超出范围");
static_assert(RHO_WALKERS >= 1 && RHO_WALKERS <= RHO_WALKERS_MAX, "RHO_WALKERS 超出范围");

// RhoState 槽位总数: play() 的 rs[] 数组与 initRhoState 生成器共用。
// 槽位按线程分段独占: 线程0 占 [0, RHO_WALKERS0), 线程 i>0 各占连续
// RHO_WALKERS 个; 线程数上限 = 1 + (RHO_STATE_SLOTS - RHO_WALKERS0)/RHO_WALKERS
// (play() 里的 n_tasks 已按此 clamp)。扩容不影响 RhoState.txt 旧档的读取:
// play() 是部分加载, 条数不足时只把缺的槽补随机。
constexpr int RHO_STATE_SLOTS = 1024;

// 定义在 rpc/rho.cpp: 一次推进连续的 W 个 RhoState (同一线程独占的一段)。
// 每个 walker 走恰好一步 (以 x 首字节选加数, 做一次仿射点加)。
//
// 返回 dp_mask: 第 i 位为 1 表示第 i 个 walker 本步命中 DP 点, 此时 rs[i]
// 已被写回最新状态, 调用方可立即读取/存档; 未命中位对应的 rs[i] 是陈旧的
// (最新状态在 thread_local 缓存里), 读取前必须先 rho_affine_flush。
template <int W>
uint32_t rho_affine_FW(RhoState* rs);

// 定义在 rpc/rho.cpp: 把 thread_local 缓存里的最新状态整体写回 rs[0..W)。
// 存档 (saveRhoState / archive) 之前、线程退出之前必须调用; 否则存的是
// 陈旧数据 (DP 命中率 2^-40, 常规运行中 rs 几乎从不被写)。
template <int W>
void rho_affine_flush(RhoState* rs);

// ---------------------------------------------------------------------------
// CPU 侧 rho 的"换起点来源" (命令行 -cpusource 设置, 默认 1)
//
// CPU 侧的 Rho 播放器在某个 walker 命中可区分点之后要给这个 walker 换一份新起点
// (线程 0 除外 —— 它的轨迹本来就是"尽量长的一条链", 换起点等于把它截断)。
// 换什么点由下面这个开关决定:
//   1 = 随机点 (改造前的行为)。
//   2 = 特殊点序列, 与 GPU 预备队的"来源 2"同一口径:
//         pos < 256  -> 步进表 adds_pub[pos] 那 256 条
//         pos >= 256 -> 阶梯第 k = pos - 255 级, 即 k*G
//       第 pos 条由 pos 现算, 阶梯不物化也没有上限, 所以这一类取不完。
//
// ⚠ 这是**独立于** GPU 预备队的一份配置 (GPU 那边见 rho.cpp 的 g_reserve_source),
//   不要合并: 计划是来源 2 以后只在 CPU 侧跑, GPU 预备队不再使用它。
// ---------------------------------------------------------------------------
extern int g_cpu_start_source;

// 定义在 rpc/rho.cpp: 按 g_cpu_start_source 给 CPU 侧的某个 walker 换一份新起点,
// 成功时**连同 times 一起清零** (线程局部缓存靠 times 判断外部重置, 只改点不改
// times 会让这次重置静默失效)。
//   返回 true  = 已换成来源给的点;
//   返回 false = 当前配置是 1 类 (或者来源 2 的游标异常), 由调用方自己回退随机点。
// 线程安全: 来源 2 的游标是原子的, 可以从任意 worker 线程调用。
bool rho_cpu_next_start(RhoState& s);

// 定义在 rpc/rho.cpp: CPU 侧序列游标的落盘 (独立文件 RhoCpuStart.txt; GPU 预备队那边
// 已经没有需要游标的来源, 不落任何状态文件)。
//   restore: play() 在起 worker 线程之前调一次, 回读"序列已发到第几条";
//   save:    与 CPU 状态存档同节奏 (on_barrier / 退出时各一次)。
// 两者都只在 g_cpu_start_source == 2 时真的读写 —— 1 类没有进度可丢, 碰这份存档只会
// 把将来那次 run 的进度盖掉。
void rho_cpu_start_restore();
void rho_cpu_start_save();

// 定义在 rpc/rho.cpp: 扫描 1/2/4/8 个 walker 的吞吐, 用来选 RHO_WALKERS
void perf_test_rho_affine_walkers();

// ---------------------------------------------------------------------------
// 实验田 (rho_lab.cpp)
//
// 玩乐/试验性质的加速点子都先落在 rpc/rho_lab.cpp: 只读生产状态, 不碰存档、不启动
// play、不动设备内存。验证成形后再考虑往生产路径搬。新入口在这里声明。
// ---------------------------------------------------------------------------

// ---- 试验 1: k40 ------------------------------------------------------------
//
// 沿固定加数链路扫 40 位可分点: 枚举 k = 1, 2, 3, ..., 把 x(k·Q) 低 40 位全 0 的
// 点连同它的 k 记下来。纯 GPU (设备侧在 rpc/cuda_lab.cu, 由 cuda.cu 末尾 #include
// 进来); 主机侧 (起点解析、文件名、断点游标、DP 落盘) 在 rpc/rho_lab.cpp。
//
// ==== 基准点 Q: 第二个形参 use_mvp ====
//   k40_play(spec, false)  Q = G    扫 k·G    —— 原来的 kg40, 落盘 Kg40_<起点>.*
//   k40_play(spec, true)   Q = MVP  扫 k·MVP  —— 落盘 Kmvp40_<起点>.* (不碰 Kg40_*)
// 两档除了 Q 完全同构: 第 m 个被检点永远是 P0 + m·Q, 记下来的 k 就是 m。
// 设备侧内核对这个区别**完全无感** —— 主机把 Q 与 stride_k·Q 分别送进两个
// __constant__ 符号, 内核只管"每步加一个常量点"。所以换链不用改 CMake、不用
// 动内核。
//
// 为什么是普通形参不是模板参数: use_mvp 在函数体里只传给 k40_chain_tag / k40_base_point /
// k40_dp_file / k40_save_cursor / k40_append_dps 这些**普通函数**, 内核一个分支都不看它
// (内核只读那两个 __constant__)。所以模板实例化带不来任何性能收益, 只会多一份符号;
// 做成形参反倒读得清楚。
//
// 怎么跑 (没有命令行开关, 是手动切换): 把 blockchain.cpp 的 play() 里那行线程
//   threads.emplace_back(k40_play, std::string("0"), false);
// 留着就行; 第三项改 true 就换成扫 k·MVP, 第一项换起点描述串。
//   <起点> 写法 (P0 = a·MVP + b·G, 与 Q 无关):
//     0            P0 = 无穷远点 (此时被检点 = m·Q)
//     1mvp         P0 = 1·MVP            (MVP = blockchain.cpp 的 pk_mvp)
//     <a>mvp       P0 = a·MVP             (a 可省略 = 1)
//     <b>g         P0 = b·G
//     <a>mvp+<b>g  P0 = a·MVP + b·G       (b 后的 g 可省略), 大小写不敏感
//   第 m 个点 (m>=1) 是 P0 + m·Q, DP 记下来的 k 就是 m (从 P0 起又加了几个 Q;
//   起点本身的 a/b 偏移不算进 k)。所以 Q=G 时 "0" 的第一个被检点是 1·G (k=1),
//   "7g" 的第一个被检点是 8·G (k=8); Q=MVP 时 "0" 的第一个被检点是 1·MVP。
//
// 落盘 (每个起点一套; 两档前缀不同, 所以也不会互相覆盖; 都在数据目录下):
//   <prefix><起点>.txt     每行 "<k> <索引>", 追加写, 首行是 # 注释
//   <prefix><起点>.state   断点游标 (已覆盖的 k 上界), 每轮覆盖写
//   prefix = "Kg40_" (use_mvp=false) / "Kmvp40_" (use_mvp=true)
// 把 .state 删掉就从 k=0 重来。
// 起点标签里的 '+' 在文件名里写成 '_', 例: 3mvp+7g -> Kg40_3mvp_7g.txt。
//
// ⚠ GLV 之后 .txt 里的 k 是**命中那个点自己的**链系数, 不再是扫描位置:
//     p        = k·Q            -> (k,        索引0)
//     beta·p   = (lambda·k)·Q   -> (lambda·k, 索引1)
//     beta²·p  = (lambda²·k)·Q  -> (lambda²·k, 索引2)
// 后两个是 mod N 的 256 位数, 所以 k 列按十进制 256 位写, 而且**不递增**。
// 只有 P0 = 无穷远时 P 才恰好等于 k·Q (beta^j·P 才还在这条链上), 起点非零时
// 内核只记 j = 0。.state 的含义一个字没变: 仍是"已覆盖的扫描位置 k 上界"。

// 起点 P0 / 基准点 Q: 65 字节非压缩编码 (0x04||x||y) + 无穷远点标记
struct K40Start {
    unsigned char ser[65];
    bool infinity;
};

// 落盘文件名前缀 ("Kg40_" / "Kmvp40_") 与链名标签 ("G" / "MVP")。
// 两档的存档互不覆盖就靠这个前缀。
std::string k40_file_prefix(bool use_mvp);
std::string k40_chain_tag(bool use_mvp);

// 基准点 Q: use_mvp = false -> G, true -> MVP (= blockchain.cpp 的 pk_mvp)。
bool k40_base_point(bool use_mvp, K40Start& out);

// 解析起点描述串 (见上), 成功返回 true
bool k40_parse_spec(const std::string& spec, uint64_t& a_mvp, uint64_t& b_g);

// 规范化的起点标签 ("0" / "1mvp" / "3mvp+7g")
std::string k40_spec_tag(uint64_t a_mvp, uint64_t b_g);

// 落盘路径 (带 use_mvp 对应的前缀)
std::string k40_dp_file(bool use_mvp, uint64_t a_mvp, uint64_t b_g);
std::string k40_state_file(bool use_mvp, uint64_t a_mvp, uint64_t b_g);

// P0 = a·MVP + b·G (a=b=0 -> 无穷远点); 与基准点 Q 无关
bool k40_make_start(uint64_t a_mvp, uint64_t b_g, K40Start& out);

// m·Q (标量乘); m = 0 -> 无穷远点。stride_k·Q 与段首点都走它。
bool k40_mul(const K40Start& base, uint64_t m, K40Start& out);

// 段首点: out[row] = P0 + (cursor + row·walkers_per_row + 1)·Q, row = 0..rows-1
// (调用方传 walkers_per_row = block_size·W, rows = grid)
bool k40_build_bases(const K40Start& p0, const K40Start& base, uint64_t cursor,
                     uint64_t walkers_per_row, int rows, std::vector<K40Start>& out);

// 断点游标读写 (文件不存在 / 读不出来 -> 0)
uint64_t k40_load_cursor(const std::string& file);
bool k40_save_cursor(const std::string& file, uint64_t cursor, bool use_mvp);

// DP 追加落盘: 第 i 条是 "ks[i] idxs[i]" (十进制, 每行一条)
// ks 是字符串是因为 GLV 后同一个扫描位置可能产出 lambda^j·k (mod N) —— 256 位的数。
bool k40_append_dps(const std::string& file, bool use_mvp, uint64_t a_mvp, uint64_t b_g,
                    const std::vector<std::string>& ks, const std::vector<uint64_t>& idxs);

// 定义在 rpc/cuda_lab.cu: 跑 k40 (GPU)。非 CUDA 构建里 cuda_stub.cpp 有抛异常的桩。
// use_mvp = false 扫 k·G, true 扫 k·MVP (基准点 Q 的选择, 见上)。
// 可以直接当函数指针传给 std::thread: std::thread(k40_play, spec, use_mvp)。
void k40_play(const std::string& spec, bool use_mvp = false);

#endif // BITCOIN_RPC_COMMON_H
