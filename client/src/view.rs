use crate::model::{ToxLogItem, WindowId};

/// The screens of a client. The client tells them about changes. Each app
/// decides how to show them.
pub trait View {
    /// Returns the window that the user looks at. A view may show none, e.g. a
    /// list of chats.
    fn active_window(&self) -> Option<WindowId>;

    /// Counts a message in `window` that the user hasn't seen.
    fn unread(&mut self, window: WindowId);

    /// Forgets the unread messages of `window`.
    fn read(&mut self, window: WindowId);

    /// Returns how many messages of `window` the user hasn't seen.
    fn unread_count(&self, window: WindowId) -> usize;

    /// Sets how many messages of `window` the user hasn't seen.
    fn set_unread(&mut self, window: WindowId, count: usize);

    /// Tells the view that the messages of `window` changed.
    fn changed(&mut self, window: WindowId);

    /// Tells the view that every message of `window` must be drawn again, e.g.
    /// after a setting that changes how messages look.
    fn redraw(&mut self, window: WindowId);

    /// Tells the view that the message at `index` in `window` changed.
    fn changed_message(&mut self, window: WindowId, index: usize);

    /// Tells the view that the window list changed.
    fn list_changed(&mut self);

    /// Adds `window` to the open windows if it isn't there yet.
    fn open_window(&mut self, window: WindowId);

    /// Closes the windows that `keep` rejects. The active window stays active
    /// if kept, otherwise the next window becomes active.
    fn retain_windows(&mut self, keep: &mut dyn FnMut(&WindowId) -> bool);

    /// Forgets the state of `window`. The window no longer exists.
    fn forget(&mut self, window: WindowId);

    /// Makes `window` active after the user made it. Returns false if the
    /// window isn't open.
    fn focus(&mut self, window: WindowId) -> bool;

    /// Makes `window` active because the system asks for it, e.g. after a tap
    /// on a notification. Returns false if the window isn't open.
    fn show(&mut self, window: WindowId) -> bool;

    /// Closes every window. The profile starts again.
    fn reset(&mut self);

    /// Returns true if the user paused the Tox logs.
    fn logs_paused(&self) -> bool;

    /// Tells the view that Tox logged `item`.
    fn logged(&mut self, item: &ToxLogItem);
}
