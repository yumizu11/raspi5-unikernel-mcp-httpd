use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::{AtomicBool, Ordering};
use core::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};

struct TaskWakerState {
    woken: AtomicBool,
}

impl TaskWakerState {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            woken: AtomicBool::new(true),
        })
    }

    fn into_waker(state: Arc<Self>) -> Waker {
        let raw = Arc::into_raw(state) as *const ();
        unsafe { Waker::from_raw(RawWaker::new(raw, &VTABLE)) }
    }
}

static VTABLE: RawWakerVTable =
    RawWakerVTable::new(clone_waker, wake_waker, wake_by_ref_waker, drop_waker);

unsafe fn clone_waker(ptr: *const ()) -> RawWaker {
    unsafe {
        Arc::increment_strong_count(ptr as *const TaskWakerState);
    }
    RawWaker::new(ptr, &VTABLE)
}

unsafe fn wake_waker(ptr: *const ()) {
    let arc = unsafe { Arc::from_raw(ptr as *const TaskWakerState) };
    arc.woken.store(true, Ordering::Release);
}

unsafe fn wake_by_ref_waker(ptr: *const ()) {
    let state = unsafe { &*(ptr as *const TaskWakerState) };
    state.woken.store(true, Ordering::Release);
}

unsafe fn drop_waker(ptr: *const ()) {
    unsafe {
        drop(Arc::from_raw(ptr as *const TaskWakerState));
    }
}

struct TaskSlot {
    id: u64,
    future: Pin<Box<dyn Future<Output = ()> + 'static>>,
    state: Arc<TaskWakerState>,
}

/// 単一アドレス空間で非同期タスクを協調駆動する自前タスクスケジューラ
pub struct CooperativeExecutor {
    tasks: Vec<TaskSlot>,
    next_id: u64,
}

impl CooperativeExecutor {
    pub const fn new() -> Self {
        Self {
            tasks: Vec::new(),
            next_id: 1,
        }
    }

    /// 新しい非同期タスクをスケジューラへ登録する
    pub fn spawn<F>(&mut self, future: F) -> u64
    where
        F: Future<Output = ()> + 'static,
    {
        let id = self.next_id;
        self.next_id += 1;
        self.tasks.push(TaskSlot {
            id,
            future: Box::pin(future),
            state: TaskWakerState::new(),
        });
        id
    }

    /// 現在登録されているアクティブなタスク数を返す
    pub fn active_task_count(&self) -> usize {
        self.tasks.len()
    }

    /// 指定したタスクIDのタスクをキャンセルして除去する
    pub fn cancel(&mut self, task_id: u64) -> bool {
        if let Some(pos) = self.tasks.iter().position(|t| t.id == task_id) {
            self.tasks.swap_remove(pos);
            true
        } else {
            false
        }
    }

    /// 起床状態にあるすべてのタスクを1ステップずつポーリングする（完了したタスクは回収される）
    pub fn poll_once(&mut self) -> usize {
        let mut polled = 0;
        let mut i = 0;
        while i < self.tasks.len() {
            let should_poll = self.tasks[i].state.woken.swap(false, Ordering::Acquire);
            if should_poll {
                polled += 1;
                let waker = TaskWakerState::into_waker(Arc::clone(&self.tasks[i].state));
                let mut cx = Context::from_waker(&waker);
                match self.tasks[i].future.as_mut().poll(&mut cx) {
                    Poll::Ready(()) => {
                        self.tasks.swap_remove(i);
                        continue;
                    }
                    Poll::Pending => {}
                }
            }
            i += 1;
        }
        polled
    }

    /// すべてのタスクを強制的に起床フラグONにして1回ずつ駆動する（ポーリング型I/Oループ向け）
    pub fn wake_and_poll_all(&mut self) -> usize {
        for task in &self.tasks {
            task.state.woken.store(true, Ordering::Release);
        }
        self.poll_once()
    }
}

impl Default for CooperativeExecutor {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::sync::atomic::AtomicUsize;

    struct YieldOnce {
        yielded: bool,
        counter: Arc<AtomicUsize>,
    }

    impl Future for YieldOnce {
        type Output = ();

        fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
            if !self.yielded {
                self.yielded = true;
                self.counter.fetch_add(1, Ordering::SeqCst);
                cx.waker().wake_by_ref();
                Poll::Pending
            } else {
                self.counter.fetch_add(10, Ordering::SeqCst);
                Poll::Ready(())
            }
        }
    }

    #[test]
    fn test_cooperative_executor() {
        let mut exec = CooperativeExecutor::new();
        let counter = Arc::new(AtomicUsize::new(0));
        exec.spawn(YieldOnce {
            yielded: false,
            counter: Arc::clone(&counter),
        });
        assert_eq!(exec.active_task_count(), 1);
        exec.poll_once();
        assert_eq!(counter.load(Ordering::SeqCst), 1);
        assert_eq!(exec.active_task_count(), 1);
        exec.poll_once();
        assert_eq!(counter.load(Ordering::SeqCst), 11);
        assert_eq!(exec.active_task_count(), 0);
    }
}
