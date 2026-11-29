import React from 'react';

export interface ModuleSubTabOption<T extends string> {
  id: T;
  label: string;
}

interface ModuleSubTabBarProps<T extends string> {
  tabs: ReadonlyArray<ModuleSubTabOption<T>>;
  activeTab: T;
  onSelect: (tabId: T) => void;
  className?: string;
}

export function ModuleSubTabBar<T extends string>({
  tabs,
  activeTab,
  onSelect,
  className = 'flex items-center gap-1 p-1 rounded-lg bg-slate-200/70 dark:bg-[#0f141c] border border-slate-300/60 dark:border-slate-800 shrink-0',
}: ModuleSubTabBarProps<T>) {
  return (
    <div className={className}>
      {tabs.map((tab) => (
        <button
          key={tab.id}
          type="button"
          onClick={() => onSelect(tab.id)}
          className={`px-3.5 py-1.5 rounded-md text-xs font-semibold transition-colors whitespace-nowrap cursor-pointer ${
            activeTab === tab.id
              ? 'bg-[#31d6c4] text-slate-950'
              : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
          }`}
        >
          {tab.label}
        </button>
      ))}
    </div>
  );
}
